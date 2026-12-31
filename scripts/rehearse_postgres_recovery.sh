#!/usr/bin/env bash
# Test PostgreSQL mechanics only. No provider credentials or production endpoints.
set -Eeuo pipefail
image=postgres:18.7-alpine3.25@sha256:4eb13de708a64eaf62abcffd1e3a79a3da2b997c19e3ed4bbb418b928f925733
box=$(docker run -d --network none --user postgres --entrypoint sleep "$image" 600)
trap 'docker rm -f "$box" >/dev/null' EXIT
docker exec -i "$box" sh -eu <<'SH'
cd /tmp
mkdir -m 700 wal
initdb -D /tmp/source -A trust --no-locale >/dev/null
cat >> source/postgresql.conf <<'PG'
listen_addresses = ''
unix_socket_directories = '/tmp'
archive_mode = on
archive_command = 'test -f /tmp/wal/%f || cp %p /tmp/wal/%f'
wal_level = replica
PG
start() {
  pg_ctl -D "/tmp/$1" -w -t 45 -l "/tmp/$1.log" -o "-p $2" start || { tail -30 "/tmp/$1.log"; exit 1; }
}
query() { psql -XqAt -h /tmp -p "$1" -d postgres -v ON_ERROR_STOP=1 -c "$2"; }
start source 5432
query 5432 "CREATE TABLE synthetic (id integer primary key); INSERT INTO synthetic VALUES(1)"
pg_basebackup -h /tmp -p 5432 -D /tmp/backup -X stream -c fast
pg_verifybackup /tmp/backup
cp -a backup replica
cp -a backup recovered
touch replica/standby.signal
echo "primary_conninfo = 'host=/tmp port=5432 user=postgres'" >> replica/postgresql.conf
start replica 5433
test "$(query 5433 'select pg_is_in_recovery()')" = t
query 5432 'insert into synthetic values(2)'
query 5432 "select pg_create_restore_point('before_third')"
query 5432 'insert into synthetic values(3)'
file=$(query 5432 'select pg_walfile_name(pg_current_wal_lsn())')
query 5432 'select pg_switch_wal()'
for i in $(seq 1 60); do
  if [ -s "/tmp/wal/$file" ] && [ "$(query 5433 'select count(*) from synthetic')" = 3 ]; then break; fi
  sleep 1
done
test -s "/tmp/wal/$file"
test "$(query 5433 'select count(*) from synthetic')" = 3
# Fence source before promotion. No shared endpoint or automatic failback.
pg_ctl -D source -m fast -w stop
pg_ctl -D replica -w promote
test "$(query 5433 'select pg_is_in_recovery()')" = f
query 5433 'insert into synthetic values(4)'
test "$(query 5433 'select sum(id) from synthetic')" = 10
echo "PASS: fenced source, verified replica promotion and new write"
# Rebuild the fenced node from the promoted primary without reusing stale WAL.
pg_basebackup -h /tmp -p 5433 -D /tmp/rejoined -X stream -c fast
touch rejoined/standby.signal
echo "primary_conninfo = 'host=/tmp port=5433 user=postgres'" >> rejoined/postgresql.conf
start rejoined 5432
test "$(query 5432 'select pg_is_in_recovery()')" = t
query 5433 'insert into synthetic values(5)'
for i in $(seq 1 45); do
  if [ "$(query 5432 'select count(*) from synthetic')" = 5 ]; then break; fi
  sleep 1
done
test "$(query 5432 'select count(*) from synthetic')" = 5
pg_ctl -D replica -m fast -w stop
pg_ctl -D rejoined -w promote
test "$(query 5432 'select pg_is_in_recovery()')" = f
query 5432 'insert into synthetic values(6)'
test "$(query 5432 'select array_agg(id order by id) from synthetic')" = '{1,2,3,4,5,6}'
echo "PASS: fenced old node rebuilt, synchronized and promoted back with all six writes"
touch recovered/recovery.signal
cat >> recovered/postgresql.conf <<'PG'
archive_mode = off
restore_command = 'cp /tmp/wal/%f %p'
recovery_target_name = 'before_third'
recovery_target_action = 'promote'
recovery_target_timeline = 'current'
hot_standby = off
PG
start recovered 5434
# A started postmaster may still reject SQL while finishing recovery.
for i in $(seq 1 60); do
  if pg_isready -q -h /tmp -p 5434 -U postgres; then break; fi
  sleep 1
done
pg_isready -q -h /tmp -p 5434 -U postgres || { tail -40 /tmp/recovered.log; exit 1; }
test "$(query 5434 'select pg_is_in_recovery()')" = f
test "$(query 5434 'select array_agg(id order by id) from synthetic')" = '{1,2}'
echo "PASS: named recovery target retained writes 1 and 2, excluded writes 3 through 6"
SH
