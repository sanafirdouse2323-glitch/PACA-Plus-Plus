"""Disposable PostgreSQL 18 recovery drill. Never pass a hosted URL or host mount."""
import os
import subprocess
import uuid

import pytest

IMAGE = "postgres:18.7-alpine3.25@sha256:4eb13de708a64eaf62abcffd1e3a79a3da2b997c19e3ed4bbb418b928f925733"

DRILL = r"""
umask 077
root=$(mktemp -d)
cd "$root"
mkdir archive primary_socket standby_socket restore_socket
export PGHOST="$root/primary_socket" PGDATABASE=postgres PGCONNECT_TIMEOUT=3
initdb -D primary --auth-local=trust --auth-host=reject --no-locale >/dev/null
cat >>primary/postgresql.conf <<EOF
listen_addresses = ''
unix_socket_directories = '$PGHOST'
archive_mode = on
archive_command = 'test ! -f $root/archive/%f && cp %p $root/archive/%f'
wal_keep_size = '64MB'
EOF
start() {
    pg_ctl -D "$1" -l "$root/$1.log" -t 30 -w start || { cat "$root/$1.log"; exit 1; }
}
sql() { psql -X -qAt -v ON_ERROR_STOP=1 -c "$1"; }
start primary
sql "CREATE ROLE tenant_a;
     CREATE TABLE markers (tenant text, marker text);
     ALTER TABLE markers ENABLE ROW LEVEL SECURITY;
     CREATE POLICY own_rows ON markers USING (tenant = current_user);
     GRANT SELECT ON markers TO tenant_a;
     INSERT INTO markers VALUES ('tenant_b','foreign');"
pg_basebackup -D restore -X stream -c fast
sql "INSERT INTO markers VALUES ('tenant_a','before')"
target=$(sql "SELECT clock_timestamp()")
sleep 1
sql "INSERT INTO markers VALUES ('tenant_a','after')"
segment=$(sql "SELECT pg_walfile_name(pg_current_wal_lsn())")
sql "SELECT pg_switch_wal()" >/dev/null
wait_for() {
    for n in $(seq 1 60); do
        if "$@"; then return 0; fi
        sleep 1
    done
    return 1
}
wait_for test -s "$root/archive/$segment"
pg_basebackup -D standby -R -X stream -c fast
cat >>standby/postgresql.conf <<EOF
unix_socket_directories = '$root/standby_socket'
archive_mode = off
EOF
start standby
sql "INSERT INTO markers VALUES ('tenant_a','replicated')"
export PGHOST="$root/standby_socket"
replicated() { test "$(sql "SELECT pg_is_in_recovery() AND count(*) = 4 FROM markers")" = t; }
wait_for replicated
pg_ctl -D primary -m fast -w stop
pg_ctl -D standby -t 30 -w promote
test "$(sql 'SELECT pg_is_in_recovery()')" = f
sql "INSERT INTO markers VALUES ('tenant_a','promoted')"
visible() { sql "SET ROLE tenant_a; SELECT string_agg(marker, ',' ORDER BY marker) FROM markers"; }
test "$(visible)" = after,before,promoted,replicated
test "$(sql 'SELECT count(*) FROM markers')" = 5
pg_ctl -D standby -m fast -w stop
export PGHOST="$root/restore_socket"
cat >>restore/postgresql.conf <<EOF
unix_socket_directories = '$PGHOST'
archive_mode = off
restore_command = 'cp $root/archive/%f %p'
recovery_target_time = '$target'
recovery_target_action = 'promote'
EOF
touch restore/recovery.signal
start restore
ready() { test "$(sql 'SELECT pg_is_in_recovery()')" = f; }
wait_for ready
test "$(visible)" = before
test "$(sql "SELECT count(*) FROM markers WHERE tenant='tenant_b' AND marker='foreign'")" = 1
test "$(sql 'SELECT count(*) FROM markers')" = 2
pg_ctl -D restore -m fast -w stop
echo isolated_recovery_verified
"""


@pytest.mark.skipif(
    not (os.getenv("GITHUB_ACTIONS") and os.getenv("PACA_TEST_ADMIN_DATABASE_URL"))
    and os.getenv("PACA_RUN_ISOLATED_RECOVERY") != "1",
    reason="requires the integration runner or explicit local Docker opt-in",
)
def test_isolated_standby_promotion_and_time_target_restore():
    name = "paca-drill-" + uuid.uuid4().hex
    try:
        result = subprocess.run(
            ["docker", "run", "--rm", "--name", name, "--network", "none",
             "--user", "postgres", "--entrypoint", "sh", "-i", IMAGE, "-seu"],
            input=DRILL, text=True, stdout=subprocess.PIPE, timeout=240, check=False,
        )
        assert result.returncode == 0, result.stdout
        assert "isolated_recovery_verified" in result.stdout.splitlines()
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "rm", "-f", name], timeout=15, check=False)
        raise
