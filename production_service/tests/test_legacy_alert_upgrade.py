"""Exercise the alert upgrade in a disposable schema and roll back all DDL."""
import os
from pathlib import Path
from uuid import uuid4

import psycopg
import pytest
from psycopg import sql


@pytest.mark.parametrize("populated", [False, True])
def test_legacy_alert_upgrade(populated: bool) -> None:
    url = os.getenv("PACA_TEST_ADMIN_DATABASE_URL")
    if not url:
        pytest.skip("requires an isolated PostgreSQL integration database")
    source = (Path(__file__).resolve().parents[1] / "paca_service" / "security_monitoring.sql").read_text(
        encoding="utf-8"
    )
    block = "DO $upgrade_alerts$" + source.split("DO $upgrade_alerts$", 1)[1].split(
        "$upgrade_alerts$;", 1
    )[0] + "$upgrade_alerts$;"
    schema = "test_alert_" + uuid4().hex
    block = block.replace("public.", schema + ".")
    with psycopg.connect(url) as conn:
        try:
            conn.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
            conn.execute(sql.SQL("SET LOCAL search_path TO {}, pg_catalog").format(sql.Identifier(schema)))
            conn.execute("""CREATE TABLE security_alerts (
                alert_id uuid PRIMARY KEY, tenant_id text, alert_type text, severity text,
                status text, workload_subject text, evidence jsonb, created_at timestamptz,
                updated_at timestamptz)""")
            conn.execute("GRANT SELECT, INSERT ON security_alerts TO paca_runtime")
            if populated:
                conn.execute("INSERT INTO security_alerts(alert_id) VALUES (%s)", (uuid4(),))
                with (
                    pytest.raises(psycopg.errors.RaiseException, match="reviewed data migration"),
                    conn.transaction(),
                ):
                    conn.execute(block)
                assert conn.execute("SELECT count(*) FROM security_alerts").fetchone() == (1,)
            else:
                conn.execute(block)
                assert conn.execute("SELECT count(*) FROM security_alerts_legacy").fetchone() == (0,)
                assert conn.execute(
                    "SELECT has_table_privilege('paca_runtime', 'security_alerts_legacy', 'SELECT,INSERT')"
                ).fetchone() == (False,)
                conn.execute(block)
        finally:
            conn.rollback()
