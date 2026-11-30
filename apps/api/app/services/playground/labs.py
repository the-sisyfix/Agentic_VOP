"""Which labs a run needs, and which target a fix runs on. Pure functions, no I/O."""

from __future__ import annotations

from .config import MODE_EPHEMERAL


class TargetUnavailable(RuntimeError):
    """Ephemeral mode is on but this run has no ready playground."""


# Scanner (connection_registry.tool) to lab. Matches the paths scan-server.py scans.
_SCANNER_LABS: tuple[tuple[str, str], ...] = (
    ("checkov", "cspm"),
    ("semgrep", "appsec"),
    ("trivy-fs", "appsec"),
    ("trivy-image", "image"),
)

# Scanners whose lab is not in the golden image on purpose (docs/known-gaps.md KG-1).
_UNSUPPORTED: tuple[str, ...] = ("serverless",)

# Host-OS scanners fix the machine itself. They keep their dedicated target for now (separate
# track), so they never get an ephemeral playground.
_HOST_OS: tuple[str, ...] = ("trivy-os", "tenable", "qualys", "rapid7")


def labs_for_scanners(scanners: list[str]) -> tuple[list[str], list[str]]:
    """Return (labs, unsupported_scanners) for the scanners selected in a run.

    A run gets the union of the labs its scanners need. Host-OS scanners need no lab and are
    ignored here. Unsupported scanners are returned so the caller can tell the user instead of
    failing later in a fix step.
    """
    labs: list[str] = []
    unsupported: list[str] = []
    for tool in scanners:
        t = (tool or "").lower()
        if any(u in t for u in _UNSUPPORTED):
            unsupported.append(tool)
            continue
        if any(h in t for h in _HOST_OS):
            continue
        # "semgrep-ec2" and "trivy-fs-ec2" must be tested before the shorter "semgrep".
        for marker, lab in _SCANNER_LABS:
            if marker in t:
                if lab not in labs:
                    labs.append(lab)
                break
    return labs, unsupported


def translate_prefix(obj, old: str, new: str):
    """Return `obj` with every string's `old` replaced by `new`, recursively.

    SA-3 plans against the baseline instance, so its steps name real resources with the
    baseline's lab prefix (for example `cspm-lab-vop-vuln-lab-env3-bucket`). A playground
    renders the same lab with its own per-lease prefix, so the steps are translated before
    they run. Strings without `old` are untouched, and `obj` itself is never modified.
    """
    if not old or not new or old == new:
        return obj
    if isinstance(obj, str):
        return obj.replace(old, new)
    if isinstance(obj, list):
        return [translate_prefix(v, old, new) for v in obj]
    if isinstance(obj, dict):
        return {k: translate_prefix(v, old, new) for k, v in obj.items()}
    return obj


def is_host_os_scanner(source: str | None) -> bool:
    s = (source or "").lower()
    return any(h in s for h in _HOST_OS)


def resolve_fix_target(
    *,
    mode: str,
    default_instance_id: str,
    registry_instance_id: str | None,
    lease_instance_id: str | None,
    source: str | None = None,
) -> str:
    """Pick the instance a fix runs on.

    1. A scanner with its own dedicated target (connection_registry.metadata.target_instance_id,
       used by the OS track) keeps it in every mode.
    2. Host-OS scanners without a dedicated target keep the static instance (separate track).
    3. In ephemeral mode the run's leased playground is used. No lease is an error, never a
       silent fallback to the shared instance (that would break the isolation the mode exists for).
    4. Otherwise the static instance, exactly as before.
    """
    if registry_instance_id:
        return registry_instance_id
    if mode == MODE_EPHEMERAL and is_host_os_scanner(source):
        return default_instance_id
    if mode == MODE_EPHEMERAL:
        if not lease_instance_id:
            raise TargetUnavailable(
                "ephemeral playground mode is on but this run has no ready playground"
            )
        return lease_instance_id
    return default_instance_id
