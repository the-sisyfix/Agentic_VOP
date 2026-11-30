"""Cancelling a run deletes only the findings that run created."""

from app import main


class _Result:
    def __init__(self, data=None, count=None):
        self.data = data or []
        self.count = count


class FakeDb:
    """Just enough of the supabase-py query builder for _delete_run_findings."""

    def __init__(self, tables: dict[str, list[dict]]):
        self.tables = tables
        self.watermark_resets: list[str] = []

    def table(self, name: str):
        return _Query(self, name)


class _Query:
    def __init__(self, db: FakeDb, name: str):
        self.db = db
        self.name = name
        self.filters: list[tuple[str, object]] = []
        self.op = "select"
        self.payload = None

    def select(self, *_a, **_k):
        self.op = "select"
        return self

    def delete(self):
        self.op = "delete"
        return self

    def update(self, payload):
        self.op = "update"
        self.payload = payload
        return self

    def eq(self, col, val):
        self.filters.append((col, val))
        return self

    def limit(self, _n):
        return self

    def _matches(self, row):
        return all(row.get(c) == v for c, v in self.filters)

    def execute(self):
        rows = self.db.tables.setdefault(self.name, [])
        if self.op == "select":
            return _Result(count=sum(1 for r in rows if self._matches(r)))
        if self.op == "delete":
            self.db.tables[self.name] = [r for r in rows if not self._matches(r)]
            return _Result()
        if self.op == "update" and self.name == "connection_registry":
            if self.payload.get("last_fetched_at") is None:
                self.db.watermark_resets.extend(v for c, v in self.filters if c == "tool")
        return _Result()


def _db(**tables):
    return FakeDb({k: list(v) for k, v in tables.items()})


def test_only_the_cancelled_runs_rows_are_deleted():
    db = _db(
        issues=[
            {"id": 1, "source": "semgrep-ec2", "agent_run_id": "run-A"},
            {"id": 2, "source": "semgrep-ec2", "agent_run_id": "run-A"},
            {"id": 3, "source": "semgrep-ec2", "agent_run_id": "run-B"},
        ],
        raw_findings=[
            {"id": 1, "source": "semgrep-ec2", "agent_run_id": "run-A"},
            {"id": 2, "source": "semgrep-ec2", "agent_run_id": "run-B"},
        ],
    )

    issues, raws = main._delete_run_findings(db, "run-A", ["semgrep-ec2"])

    assert (issues, raws) == (2, 1)
    assert [r["id"] for r in db.tables["issues"]] == [3]
    assert [r["id"] for r in db.tables["raw_findings"]] == [2]


def test_other_scanners_are_untouched():
    db = _db(
        issues=[
            {"id": 1, "source": "semgrep-ec2", "agent_run_id": "run-A"},
            {"id": 2, "source": "checkov-ec2", "agent_run_id": "run-A"},
        ],
        raw_findings=[],
    )

    main._delete_run_findings(db, "run-A", ["semgrep-ec2"])

    assert [r["source"] for r in db.tables["issues"]] == ["checkov-ec2"]


def test_watermark_is_kept_while_another_runs_rows_remain():
    db = _db(
        issues=[
            {"id": 1, "source": "osv", "agent_run_id": "run-A"},
            {"id": 2, "source": "osv", "agent_run_id": "run-B"},
        ],
        raw_findings=[],
    )

    main._delete_run_findings(db, "run-A", ["osv"])

    assert db.watermark_resets == []


def test_watermark_is_reset_when_nothing_else_remains():
    db = _db(
        issues=[{"id": 1, "source": "osv", "agent_run_id": "run-A"}],
        raw_findings=[{"id": 1, "source": "osv", "agent_run_id": "run-A"}],
    )

    main._delete_run_findings(db, "run-A", ["osv"])

    assert db.watermark_resets == ["osv"]


def test_cancelling_a_run_with_no_rows_is_a_noop():
    db = _db(issues=[{"id": 9, "source": "osv", "agent_run_id": "run-B"}], raw_findings=[])

    assert main._delete_run_findings(db, "run-A", ["osv"]) == (0, 0)
    assert len(db.tables["issues"]) == 1
    assert db.watermark_resets == []
