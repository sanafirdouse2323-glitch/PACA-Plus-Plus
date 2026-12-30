"""Shared freshness transaction protocol for local and distributed anchors."""
from __future__ import annotations


class AnchorTransaction:
    """Only fixed internal statements; no caller-controlled SQL."""

    def __init__(self, conn, *, distributed: bool = False, commit_guard=None,
                 after_commit_guard=None, automatic_failover: bool = False):
        self.conn = conn
        self.distributed = distributed
        self.commit_guard = commit_guard
        self.after_commit_guard = after_commit_guard
        self.automatic_failover = automatic_failover
        self.table = "paca_anchor.anchors" if distributed else "anchors"

    def _execute(self, statement: str, params=()):
        if self.distributed:
            statement = statement.replace("?", "%s")
        return self.conn.execute(statement, params)

    def verify(self):
        if self.commit_guard is not None:
            self.commit_guard()

    def begin(self):
        self.verify()
        self.conn.execute("BEGIN" if self.distributed else "BEGIN IMMEDIATE")

    def commit(self):
        if self.distributed:
            self.verify()
            self.conn.execute("COMMIT")
            if self.commit_guard is not None:
                self.commit_guard()
            if self.after_commit_guard is not None:
                self.after_commit_guard()
        else:
            self.conn.commit()

    def read(self, scope: str):
        return self._execute(
            f"SELECT generation,digest,migration_state,in_flight,proposed_digest FROM {self.table} WHERE scope=?",
            (scope,),
        ).fetchone()

    def create(self, scope: str, digest: str, *, pending: bool = False):
        self._execute(
            f"INSERT INTO {self.table}(scope,generation,digest,migration_state) "
            "VALUES (?,0,?,?) ON CONFLICT DO NOTHING",
            (scope, digest, "pending" if pending else "fresh"),
        )

    def confirm(self, scope: str):
        # A read-only transaction emits no WAL. In automatic HA mode this
        # no-op update makes the read depend on a synchronous WAL barrier,
        # including any previously visible but ambiguously acknowledged row.
        return self._execute(
            f"UPDATE {self.table} SET generation=generation WHERE scope=?", (scope,)
        ).rowcount == 1

    def reserve(self, scope: str):
        self._execute(f"UPDATE {self.table} SET migration_state='pending' WHERE scope=?", (scope,))

    def intent(self, scope: str):
        return self._execute(
            f"UPDATE {self.table} SET in_flight=1,proposed_digest=NULL WHERE scope=? AND in_flight=0",
            (scope,),
        ).rowcount == 1

    def propose(self, scope: str, digest: str):
        return self._execute(
            f"UPDATE {self.table} SET proposed_digest=? WHERE scope=? AND in_flight=1",
            (digest, scope),
        ).rowcount == 1

    def finalize(self, scope: str, generation: int, expected: str, proposed: str, migration: str):
        return self._execute(
            f"""UPDATE {self.table} SET generation=?,digest=?,migration_state=?,in_flight=0,proposed_digest=NULL
               WHERE scope=? AND generation=? AND digest=? AND in_flight=1 AND proposed_digest=?""",
            (generation + 1, proposed, migration, scope, generation, expected, proposed),
        ).rowcount == 1
