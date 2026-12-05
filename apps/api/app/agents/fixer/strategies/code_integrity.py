"""Post-edit code integrity: an edit must not introduce undefined names (Python).

A scanner re-scan proves the vulnerable pattern is gone; `py_compile` proves the
file parses. Neither notices that `SECRET_KEY = os.getenv(...)` was written into
a module that never imports `os` — the file passes both and crashes with
NameError the first time it loads. That is not a fix.

This check compares the edited file with the backup taken just before the edit
and reports names that are used but never bound anywhere in the file AFTER the
edit and were not already in that state BEFORE it. Only what the edit
introduced counts, so pre-existing problems never block a fix.

Deliberately scope-insensitive (a name bound in any scope counts as defined),
which keeps false positives near zero at the cost of missing some real
undefined names. When the check cannot attribute (star import, unparseable
original) it says so and does not judge.

The script runs on the target with the stdlib only and prints identifiers, never
source text.
"""

from __future__ import annotations

import json as _json
import shlex
from dataclasses import dataclass

# The analysis itself: scan(source_text) -> names used but never bound, or None
# when a star import makes that unknowable. Shared by the on-target script and
# the in-process check of a planned edit, so both judge identically.
_SCAN = (
    "import ast,builtins\n"
    "def scan(src):\n"
    "    t=ast.parse(src)\n"
    "    bound=set(dir(builtins))|{'__file__','__name__','__doc__','__builtins__','__spec__',"
    "'__loader__','__package__','__path__','__annotations__','__module__','__qualname__','__class__'}\n"
    "    used=set()\n"
    "    for n in ast.walk(t):\n"
    "        if isinstance(n,ast.Name):\n"
    "            (used if isinstance(n.ctx,ast.Load) else bound).add(n.id)\n"
    "        elif isinstance(n,(ast.Import,ast.ImportFrom)):\n"
    "            for a in n.names:\n"
    "                if a.name=='*': return None\n"
    "                bound.add((a.asname or a.name).split('.')[0])\n"
    "        elif isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)): bound.add(n.name)\n"
    "        elif isinstance(n,ast.arg): bound.add(n.arg)\n"
    "        elif isinstance(n,ast.ExceptHandler) and n.name: bound.add(n.name)\n"
    "        elif isinstance(n,(ast.Global,ast.Nonlocal)): bound.update(n.names)\n"
    "        for attr in ('name','rest'):\n"
    "            v=getattr(n,attr,None)\n"
    "            if type(n).__name__.startswith('Match') and isinstance(v,str): bound.add(v)\n"
    "    return used-bound\n"
)

# Runs on the target: python3 -c SCRIPT <before> <after>
_SCRIPT = _SCAN + (
    "import json,sys\n"
    "def read(p):\n"
    "    return open(p,encoding='utf-8',errors='replace').read()\n"
    "try:\n"
    "    after=scan(read(sys.argv[2]))\n"
    "except SyntaxError as e:\n"
    "    print(json.dumps({'status':'after_unparseable','detail':str(e)[:200]})); sys.exit(0)\n"
    "try:\n"
    "    before=scan(read(sys.argv[1]))\n"
    "except SyntaxError:\n"
    "    before='unparseable'\n"
    "if after is None or before is None:\n"
    "    print(json.dumps({'status':'star_import'}))\n"
    "elif before=='unparseable':\n"
    "    print(json.dumps({'status':'before_unparseable'}))\n"
    "else:\n"
    "    print(json.dumps({'status':'ok','new_undefined':sorted(after-before)}))\n"
)


def new_undefined_names(before: str, after: str) -> list[str] | None:
    """Names `after` uses but never binds that `before` did not already lack.

    The same analysis SA-4's post-edit gate runs on the target, applied to
    source text in-process. None when it cannot judge (a side does not parse,
    or a star import).
    """
    ns: dict = {}
    exec(_SCAN, ns)  # noqa: S102 — fixed, module-owned source
    try:
        a = ns["scan"](after)
        b = ns["scan"](before)
    except SyntaxError:
        return None
    if a is None or b is None:
        return None
    return sorted(a - b)


@dataclass(frozen=True)
class IntegrityVerdict:
    passed: bool
    note: str


def applies_to(file_path: str | None) -> bool:
    """Python source files only."""
    return bool(file_path) and file_path.endswith(".py")


def build_command(backup_path: str, file_path: str) -> str:
    return f"python3 -c {shlex.quote(_SCRIPT)} {shlex.quote(backup_path)} {shlex.quote(file_path)}"


def parse(stdout: str, stderr: str, exit_code: int) -> IntegrityVerdict:
    """Fail-closed on anything but a clean, attributable answer."""
    if exit_code != 0:
        return IntegrityVerdict(
            False, f"integrity check could not run (exit={exit_code}): {(stderr or '')[:200]}"
        )
    try:
        data = _json.loads((stdout or "").strip())
    except (ValueError, TypeError):
        return IntegrityVerdict(False, "integrity check produced no readable result")
    if not isinstance(data, dict):
        return IntegrityVerdict(False, "integrity check produced no readable result")
    status = data.get("status")
    if status == "ok":
        new = [n for n in data.get("new_undefined") or [] if isinstance(n, str)]
        if new:
            return IntegrityVerdict(
                False,
                f"the edit uses name(s) never defined or imported in the file: {', '.join(new[:10])} "
                "— the module would fail with NameError",
            )
        return IntegrityVerdict(True, "no new undefined names introduced by the edit")
    if status == "after_unparseable":
        return IntegrityVerdict(False, f"edited file does not parse: {data.get('detail', '')}")
    if status in ("star_import", "before_unparseable"):
        why = (
            "the file uses a star import"
            if status == "star_import"
            else "the original file does not parse"
        )
        return IntegrityVerdict(
            True, f"not checked: {why}, so new undefined names cannot be attributed"
        )
    return IntegrityVerdict(False, "integrity check produced an unknown result")
