"""Finding identity without a scan-time fingerprint (finding_identity).

Replays the serverless run where three findings of one rule sat on lines 20,
21 and 24: the line-20 package fixed lines 20-21, and the line-21 package was
rolled back because SA-4 could no longer tell which match was its own. With
identity recorded when the target was provably in the scanned state, the
line-21 finding is recognised as already remediated.
"""

from types import SimpleNamespace

import pytest

from app.agents.fixer import finding_identity as fi
from app.agents.fixer.config import FixerConfig
from app.agents.fixer.strategies.code_edit_strategy import CodeEditStrategy
from tests.test_rescan_instance import EDITED, PRISTINE, RULE, _Box, _ctx, _fp, _judge_after_edit

PATH = "/opt/vuln-labs/serverless-lab/lambda_function.py"


@pytest.fixture(autouse=True)
def _no_real_database(monkeypatch):
    """Only the fake client below: never fall back to the real public schema."""
    monkeypatch.setattr(fi, "_clients", lambda sb: [sb])


# ---------------------------------------------------------------- scan context (read-only)
class _Q:
    def __init__(self, rows):
        self.rows, self.filters = rows, {}

    def select(self, *_):
        return self

    def eq(self, col, val):
        self.filters[col] = val
        return self

    def limit(self, _):
        return self

    def execute(self):
        rows = [r for r in self.rows if all(r.get(k) == v for k, v in self.filters.items())]
        return SimpleNamespace(data=rows)


class _SB:
    def __init__(self, rows):
        self.rows = rows

    def table(self, name):
        assert name == "raw_findings"
        return _Q(self.rows)


def _raw(i, line, rule=RULE, path=PATH, run="scan-1", source="serverless-ec2"):
    return {
        "id": i,
        "agent_run_id": run,
        "source": source,
        "raw": {"rule_id": rule, "path": path, "start_line": line},
    }


SCAN = [
    _raw(1, 20),
    _raw(2, 21),
    _raw(3, 24),
    _raw(4, 32, rule="opt.vuln-labs.results.serverless-log-sensitive-data"),  # other rule
    _raw(5, 20, path="/other/file.py"),  # other file
    _raw(6, 7, run="scan-0"),  # older scan
]


def test_scan_context_lists_only_this_rule_file_and_scan():
    sc = fi.load_scan_context(_SB(SCAN), 2, "serverless-ec2", RULE)
    assert (sc.line, sc.scan_lines, sc.scan_run_id) == (21, (20, 21, 24), "scan-1")


@pytest.mark.parametrize(
    "source", ["trivy-fs-ec2", "checkov-ec2", "trivy-image-ec2", "trivy-os-ec2"]
)
def test_scan_context_only_for_semgrep_family(source):
    assert fi.load_scan_context(_SB(SCAN), 2, source, RULE) is None


def test_scan_context_missing_row_or_fields():
    assert fi.load_scan_context(_SB(SCAN), 999, "serverless-ec2", RULE) is None
    assert fi.load_scan_context(_SB(SCAN), None, "serverless-ec2", RULE) is None
    bad = [{"id": 1, "agent_run_id": "r", "source": "serverless-ec2", "raw": {"rule_id": RULE}}]
    assert fi.load_scan_context(_SB(bad), 1, "serverless-ec2", RULE) is None


# ---------------------------------------------------------------- cache
def test_cache_is_bounded_and_expires(monkeypatch):
    c = fi._IdentityCache()
    monkeypatch.setattr(fi, "_MAX_ENTRIES", 2)
    c.store("a", {1: "x"})
    c.store("b", {1: "y"})
    c.store("c", {1: "z"})
    assert c.lookup("a", 1) is None and c.lookup("c", 1) == "z"
    now = fi.time.monotonic()
    monkeypatch.setattr(fi.time, "monotonic", lambda: now + fi._TTL_S + 1)
    assert c.lookup("c", 1) is None


# ---------------------------------------------------------------- observation on the target
def _scan_ctx_for(ctx, line):
    return ctx.model_copy(
        update={
            "scan_finding_line": line,
            "scan_match_lines": [20, 21, 24],
            "scan_identity_key": "k",
        }
    )


def _strategy(monkeypatch, box):
    s = CodeEditStrategy(config=FixerConfig(), emit_fn=lambda *a, **k: None)
    monkeypatch.setattr(s, "_executor_for", lambda _ctx: box)
    return s


def test_target_in_scanned_state_fingerprints_every_finding(tmp_path, monkeypatch):
    box = _Box(tmp_path, PRISTINE)
    base = _strategy(monkeypatch, box).baseline_rescan(_scan_ctx_for(_ctx(box), 20))
    assert base.state == "present" and base.instance == _fp(PRISTINE, 20)
    assert base.snapshot == {20: _fp(PRISTINE, 20), 21: _fp(PRISTINE, 21), 24: _fp(PRISTINE, 24)}


def test_target_differing_from_scan_records_nothing(tmp_path, monkeypatch):
    # EDITED: line 20-21 changed and a line inserted → matches no longer on 20/21/24.
    box = _Box(tmp_path, EDITED)
    base = _strategy(monkeypatch, box).baseline_rescan(_scan_ctx_for(_ctx(box), 24))
    assert base.state == "present" and base.instance is None and base.snapshot is None
    assert "differs from the scanned state" in base.note


def test_finding_not_in_scan_lines_records_nothing(tmp_path, monkeypatch):
    box = _Box(tmp_path, PRISTINE)
    ctx = _ctx(box).model_copy(update={"scan_finding_line": 99, "scan_match_lines": [20, 21, 24]})
    base = _strategy(monkeypatch, box).baseline_rescan(ctx)
    assert base.instance is None and base.snapshot is None


# ---------------------------------------------------------------- the reported sequence
def test_sibling_run_recognises_code_already_removed(tmp_path, monkeypatch):
    cache = fi._IdentityCache()
    box = _Box(tmp_path, PRISTINE)
    s = _strategy(monkeypatch, box)

    # Run 1 — line-20 finding, target pristine: identity recorded for all three.
    ctx1 = _scan_ctx_for(_ctx(box), 20)
    base1 = s.baseline_rescan(ctx1)
    cache.store("k", base1.snapshot)
    # Its edit removes lines 20 AND 21 (as SA-3 did) — the line-21 finding goes with it.
    box.write(
        [
            *PRISTINE[:19],
            "AWS_ACCESS_KEY = os.environ.get('A')",
            "AWS_SECRET_KEY = os.environ.get('B')",
            *PRISTINE[21:],
        ]
    )
    assert _judge_after_edit(s, ctx1, base1).passed

    # Run 2 — line-21 finding: its recorded code is gone though the rule still
    # fires on line 24 → already remediated, nothing edited.
    ctx2 = _ctx(box, fingerprint=cache.lookup("k", 21))
    base2 = s.baseline_rescan(ctx2)
    assert base2.state == "absent" and "already changed" in base2.result.comparison_note

    # Run 3 — line-24 finding: still present, judged on its own code.
    ctx3 = _ctx(box, fingerprint=cache.lookup("k", 24))
    base3 = s.baseline_rescan(ctx3)
    assert base3.state == "present" and base3.instance == _fp(PRISTINE, 24)
