"""Identity of a Semgrep-family finding when the scan source stamps no fingerprint.

A Semgrep rule can match several lines of one file and each match is its own
finding. SA-4 tells them apart by a fingerprint of the matched code
(rescan_builder.code_fingerprint). The scan source can stamp it at scan time
(raw.code_fingerprint); when it doesn't, SA-4 can still establish it on the fix
target, but only at a moment it can prove the target file is in the state the
scanner saw:

    the rule's matches on the target start on exactly the lines the scanner
    reported for that rule and file in that scan.

When that holds, line numbers are trustworthy, so every finding of the rule in
the file is fingerprinted at once. Those fingerprints are kept here, keyed by
the scan, so a later fix run for a sibling finding can still recognise its own
code after an earlier fix has shifted the file. If it does not hold (the target
was edited since the scan), nothing is recorded and SA-4 judges the whole rule.

Storage is in-process and bounded: no schema change, nothing shared is written.
A restart or a different worker simply loses the cache, and SA-4 falls back to
judging the whole rule — slower to credit, never laxer.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any

from .strategies import rescan_builder

_MAX_ENTRIES = 512
_TTL_S = 12 * 3600
_MAX_SCAN_ROWS = 5000


@dataclass(frozen=True)
class ScanContext:
    """Where this finding sits in the scan that reported it."""

    scan_run_id: str  # agent_run_id of the fetch that persisted the raw finding
    rule: str
    path: str
    line: int  # this finding's reported start line
    scan_lines: tuple[int, ...]  # start lines of every finding of this rule+file in that scan

    @property
    def key(self) -> str:
        """Cache key: one scan, one file, one rule."""
        return f"{self.scan_run_id}|{self.path}|{rescan_builder.rule_slug(self.rule)}"


def load_scan_context(
    sb: Any, raw_finding_id: int | None, source: str, rule: str
) -> ScanContext | None:
    """Build the ScanContext from raw_findings (read-only). None if it cannot be built."""
    if raw_finding_id is None or not rule or not rescan_builder.supports_fingerprints(source):
        return None
    for client in _clients(sb):
        try:
            row = (
                client.table("raw_findings")
                .select("agent_run_id, source, raw")
                .eq("id", raw_finding_id)
                .limit(1)
                .execute()
                .data
                or []
            )
        except Exception:  # noqa: BLE001, S112 — try the next client; no identity is safe
            continue
        if not row:
            continue
        run_id, raw_source, raw = (
            row[0].get("agent_run_id"),
            row[0].get("source"),
            row[0].get("raw") or {},
        )
        path, line = raw.get("path"), raw.get("start_line")
        if not run_id or not isinstance(path, str) or not isinstance(line, int):
            return None
        try:
            siblings = (
                client.table("raw_findings")
                .select("raw")
                .eq("agent_run_id", run_id)
                .eq("source", raw_source)
                .limit(_MAX_SCAN_ROWS)
                .execute()
                .data
                or []
            )
        except Exception:  # noqa: BLE001
            return None
        lines = sorted(
            {
                (s.get("raw") or {}).get("start_line")
                for s in siblings
                if isinstance((s.get("raw") or {}).get("start_line"), int)
                and (s.get("raw") or {}).get("path") == path
                and rescan_builder.rule_ids_match((s.get("raw") or {}).get("rule_id") or "", rule)
            }
        )
        if line not in lines:
            return None
        return ScanContext(
            scan_run_id=str(run_id), rule=rule, path=path, line=line, scan_lines=tuple(lines)
        )
    return None


def _clients(sb: Any) -> list[Any]:
    """The caller's client first, then the public schema (demo issues point at public raw rows)."""
    clients = [sb]
    try:
        from ...db import supabase_admin  # noqa: PLC0415

        clients.append(supabase_admin())
    except Exception:  # noqa: BLE001, S110
        pass
    return clients


class _IdentityCache:
    """Bounded, expiring map: scan key → {start_line: fingerprint}."""

    def __init__(self) -> None:
        self._data: OrderedDict[str, tuple[float, dict[int, str]]] = OrderedDict()
        self._lock = threading.Lock()

    def store(self, key: str, snapshot: dict[int, str]) -> None:
        with self._lock:
            self._data[key] = (time.monotonic(), dict(snapshot))
            self._data.move_to_end(key)
            while len(self._data) > _MAX_ENTRIES:
                self._data.popitem(last=False)

    def lookup(self, key: str, line: int) -> str | None:
        """The fingerprint recorded for the finding at `line` of this scan, if any."""
        with self._lock:
            hit = self._data.get(key)
            if hit is None:
                return None
            stamped, snapshot = hit
            if time.monotonic() - stamped > _TTL_S:
                self._data.pop(key, None)
                return None
            return snapshot.get(line)

    def clear(self) -> None:
        with self._lock:
            self._data.clear()


IDENTITY_CACHE = _IdentityCache()
