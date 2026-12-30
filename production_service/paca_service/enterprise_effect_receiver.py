"""Enterprise-owned PostgreSQL integration, not a proxy or synthetic data API.

Run independently of the gateway. A reviewed, deployment-pinned definer
function performs each business operation in the same transaction as the
existing encrypted receipt. Callers cannot supply SQL, procedure names,
tenant, destination, or credentials.
"""
from __future__ import annotations

import asyncio
import hmac
import json
import os
import re
import time
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass
from threading import BoundedSemaphore
from uuid import UUID

from fastapi import FastAPI, Request, Response
from psycopg import Error, sql
from psycopg.conninfo import conninfo_to_dict
from psycopg.rows import tuple_row
from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool
from starlette.concurrency import run_in_threadpool

from .effect_contract import (
    MAX_EFFECT_BODY, _security_headers, lookup_proof, parse_success_body, verify_lookup,
)
from .effect_ha import EffectReceiverHA
from .effect_receiver import ReceiptCipher, local_effect_endpoint
from .gateway_host import verify_gateway_host
from .ha_authority import _protected_file
from .http_transport import decode_strict_json

_NAME = re.compile(r"[a-z][a-z0-9_]{0,62}")
_TENANT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,255}")
_ACTION = re.compile(r"[A-Za-z][A-Za-z0-9_.:-]{0,127}")
_ROUTE = re.compile(r"/v1/paca/effects/[a-z][a-z0-9_-]{0,63}/\{resource_id\}")


def require(condition, code):
    if not condition:
        raise ValueError(code)


def _secret(value):
    require(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value),
            "enterprise_receiver_secret_invalid")
    return bytes.fromhex(value)


@dataclass(frozen=True)
class Route:
    method: str
    path: str
    action: str
    function: str

    @property
    def signature(self):
        return f"paca_enterprise.{self.function}(uuid,text,text,jsonb)"


@dataclass(frozen=True, repr=False)
class ReceiverConfig:
    database: str
    cluster: str
    tenant: str
    routes: tuple[Route, ...]
    max_in_flight: int
    signing: bytes
    bearer: bytes
    lookup_key: bytes
    lookup_bearer: bytes
    cipher: ReceiptCipher

    @classmethod
    def parse(cls, raw):
        require(type(raw) is dict and set(raw) == {
            "database", "cluster_id", "tenant", "routes", "max_in_flight",
            "effect_key_hex", "service_bearer_hex", "lookup_key_hex", "lookup_bearer_hex",
            "receipt_active_key", "receipt_keys_hex",
        }, "enterprise_receiver_config_fields")
        database, cluster, tenant = raw["database"], raw["cluster_id"], raw["tenant"]
        require(isinstance(database, str) and _NAME.fullmatch(database)
                and isinstance(cluster, str) and re.fullmatch(r"[1-9][0-9]{0,19}", cluster)
                and isinstance(tenant, str) and _TENANT.fullmatch(tenant),
                "enterprise_receiver_identity_invalid")
        limit = raw["max_in_flight"]
        require(type(limit) is int and 1 <= limit <= 32, "enterprise_receiver_admission_invalid")
        routes, paths, actions, functions = [], set(), set(), set()
        require(type(raw["routes"]) is list and 1 <= len(raw["routes"]) <= 64,
                "enterprise_receiver_routes_invalid")
        for row in raw["routes"]:
            require(type(row) is dict and set(row) == {"method", "path", "action", "function"}
                    and all(isinstance(v, str) for v in row.values()),
                    "enterprise_receiver_route_fields")
            route = Route(**row)
            require(route.method in {"POST", "PUT", "PATCH", "DELETE"}
                    and _ROUTE.fullmatch(route.path) and _ACTION.fullmatch(route.action)
                    and _NAME.fullmatch(route.function) and route.path not in paths
                    and route.action not in actions and route.function not in functions,
                    "enterprise_receiver_route_invalid_or_duplicate")
            routes.append(route)
            paths.add(route.path)
            actions.add(route.action)
            functions.add(route.function)
        signing, bearer, lookup_key, lookup_bearer = (
            _secret(raw[name]) for name in
            ("effect_key_hex", "service_bearer_hex", "lookup_key_hex", "lookup_bearer_hex")
        )
        ring = raw["receipt_keys_hex"]
        require(type(ring) is dict and 1 <= len(ring) <= 16, "enterprise_receiver_keyring_invalid")
        keys = {name: _secret(value) for name, value in ring.items()}
        require(len({signing, bearer, lookup_key, lookup_bearer, *keys.values()}) == len(keys) + 4,
                "enterprise_receiver_credentials_not_independent")
        cipher = ReceiptCipher(raw["receipt_active_key"], keys, signing_key=signing)
        return cls(database, cluster, tenant, tuple(routes), limit,
                   signing, bearer, lookup_key, lookup_bearer, cipher)


def validate_dsn(dsn, config):
    try:
        opts = conninfo_to_dict(dsn)
    except (Error, ValueError, TypeError):
        raise ValueError("enterprise_receiver_dsn_invalid") from None
    require(opts.get("sslmode") == "verify-full" and bool(opts.get("host"))
            and os.path.isabs(opts.get("sslrootcert", ""))
            and opts.get("user") == "paca_effect_receiver" and opts.get("dbname") == config.database
            and not any(opts.get(key) for key in ("service", "hostaddr", "options", "replication"))
            and bool(opts.get("password")), "enterprise_receiver_dsn_invalid")


def verify_runtime(conn, config, *, sync_mode):
    """Verify actual backend, TLS, role and minimal receipt permissions."""
    row = conn.execute(
        """SELECT current_user='paca_effect_receiver', session_user='paca_effect_receiver',
                  current_database()=%s,
                  (SELECT system_identifier::text FROM pg_catalog.pg_control_system())=%s,
                  NOT pg_is_in_recovery(), current_setting('fsync')='on',
                  current_setting('full_page_writes')='on',
                  (SELECT ssl FROM pg_catalog.pg_stat_ssl WHERE pid=pg_backend_pid()),
                  NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolbypassrls OR rolreplication),
                  NOT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members WHERE member=r.oid),
                  NOT has_database_privilege(current_user,current_database(),'CREATE,TEMP'),
                  NOT has_schema_privilege(current_user,'public','CREATE'),
                  NOT has_schema_privilege(current_user,'paca_enterprise','CREATE'),
                  NOT has_schema_privilege(current_user,'paca_effect_receiver','CREATE'),
                  NOT has_schema_privilege(current_user,'paca_effect_ha','USAGE,CREATE'),
                  NOT has_table_privilege(current_user,'paca_effect_receiver.receipts',
                                          'DELETE,TRUNCATE,TRIGGER,REFERENCES'),
                  has_function_privilege(current_user,'public.paca_ha_barrier()','EXECUTE'),
                  (SELECT tenant_id FROM paca_effect_receiver.tenant_binding)=%s,
                  NOT has_table_privilege(current_user,'paca_effect_receiver.tenant_binding',
                                          'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES'),
                  NOT has_any_column_privilege(current_user,'paca_effect_receiver.tenant_binding',
                                               'INSERT,UPDATE,REFERENCES'),
                  current_setting('synchronous_commit')=%s,
                  current_setting('transaction_isolation')='read committed',
                  current_setting('row_security')='on',
                  EXISTS (
                    SELECT 1 FROM pg_catalog.pg_constraint c
                    WHERE c.contype='f' AND c.convalidated
                      AND c.conrelid='paca_effect_receiver.receipts'::regclass
                      AND c.confrelid='paca_effect_receiver.tenant_binding'::regclass
                      AND c.conkey=ARRAY[(SELECT attnum FROM pg_catalog.pg_attribute
                        WHERE attrelid=c.conrelid AND attname='tenant_id' AND NOT attisdropped)]
                      AND c.confkey=ARRAY[(SELECT attnum FROM pg_catalog.pg_attribute
                        WHERE attrelid=c.confrelid AND attname='tenant_id' AND NOT attisdropped)]
                  )
           FROM pg_catalog.pg_roles r WHERE r.rolname=current_user""",
        (config.database, config.cluster, config.tenant, sync_mode),
    ).fetchone()
    require(row == (True,) * 24, "enterprise_receiver_runtime_boundary_invalid")


def verify_function(conn, route):
    """Fail closed if the reviewed definer signature or privilege boundary drifts."""
    row = conn.execute(
        """SELECT p.prosecdef, p.prokind='f', p.provolatile='v', NOT p.proretset,
                  p.prorettype='pg_catalog.jsonb'::regtype,
                  p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']::text[],
                  NOT pg_has_role(current_user,p.proowner,'MEMBER'),
                  NOT (o.rolsuper OR o.rolcreaterole OR o.rolcreatedb OR o.rolreplication
                       OR o.rolbypassrls OR o.rolcanlogin),
                  NOT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members WHERE member=o.oid),
                  has_function_privilege(current_user,p.oid,'EXECUTE'),
                  NOT EXISTS (SELECT 1 FROM pg_catalog.aclexplode(
                        coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
                        WHERE a.grantee=0 AND a.privilege_type='EXECUTE')
           FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_roles o ON o.oid=p.proowner
           WHERE p.oid=pg_catalog.to_regprocedure(%s)""", (route.signature,),
    ).fetchone()
    require(row == (True,) * 11, "enterprise_receiver_function_boundary_invalid")


def verify_no_alternate_db_access(conn, config):
    """Reject direct business tables, sequences and unregistered user routines."""
    row = conn.execute(
        """SELECT EXISTS (
             SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
             WHERE left(n.nspname,3)<>'pg_' AND n.nspname<>'information_schema'
               AND c.oid NOT IN ('paca_effect_receiver.receipts'::regclass,
                                 'paca_effect_receiver.tenant_binding'::regclass)
               AND CASE WHEN c.relkind IN ('r','p','v','m','f') THEN
                     (has_table_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
                      OR has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES'))
                    WHEN c.relkind='S' THEN
                     has_sequence_privilege(current_user,c.oid,'USAGE,SELECT,UPDATE')
                    ELSE false END
           ), EXISTS (
             SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
             WHERE left(n.nspname,3)<>'pg_' AND n.nspname<>'information_schema'
               AND has_schema_privilege(current_user,n.oid,'USAGE')
               AND has_function_privilege(current_user,p.oid,'EXECUTE')
               AND p.oid<> 'public.paca_ha_barrier()'::regprocedure
               AND p.oid NOT IN (SELECT pg_catalog.to_regprocedure(s) FROM unnest(%s::text[]) s)
           ), EXISTS (
             SELECT 1 FROM pg_catalog.pg_namespace n
             WHERE left(n.nspname,3)<>'pg_' AND n.nspname<>'information_schema'
               AND has_schema_privilege(current_user,n.oid,'CREATE')
           )""", ([route.signature for route in config.routes],),
    ).fetchone()
    require(row == (False, False, False), "enterprise_receiver_alternate_database_access")


def handler_for(route):
    statement = sql.SQL("SELECT {}.{}(%s::uuid,%s::text,%s::text,%s::jsonb)").format(
        sql.Identifier("paca_enterprise"), sql.Identifier(route.function),
    )

    def apply(conn, claims, arguments):
        require(type(arguments) is dict, "enterprise_receiver_object_required")
        verify_function(conn, route)
        row = conn.execute(statement, (claims["execution"], claims["tenant"],
                                       claims["resource"], Jsonb(arguments))).fetchone()
        require(row is not None and type(row[0]) is dict, "enterprise_receiver_result_invalid")
        result = json.dumps(row[0], ensure_ascii=True, sort_keys=True, separators=(",", ":"),
                            allow_nan=False).encode("ascii")
        require(len(result) <= MAX_EFFECT_BODY, "enterprise_receiver_result_too_large")
        return 200, result
    return apply


def lookup_endpoint(config, transaction, admission):
    async def endpoint(request: Request):
        if not admission.acquire(blocking=False):
            return Response(status_code=503)
        try:
            execution = request.path_params.get("execution_id")
            try:
                require(isinstance(execution, str) and str(UUID(execution)) == execution,
                        "effect_lookup_execution_invalid")
                require(request.method == "GET" and request.scope.get("raw_path") ==
                        ("/v1/paca/receipts/" + execution).encode("ascii")
                        and not request.scope.get("query_string"), "effect_lookup_path_invalid")
                fields = _security_headers(request.scope["headers"])
                require(fields.get("content-length", "0") == "0"
                        and "transfer-encoding" not in fields and "content-type" not in fields
                        and fields.get("content-encoding", "identity") == "identity",
                        "effect_lookup_body_forbidden")
                credential = fields.get("authorization", "")
                if not hmac.compare_digest(credential, "Bearer " + config.lookup_bearer.hex()):
                    return Response(status_code=401)
                envelope = fields.get("x-paca-effect-envelope", "")
                claims = verify_lookup(config.lookup_key, envelope,
                                       fields.get("x-paca-effect-signature", ""),
                                       execution=execution, tenant=config.tenant)
                require(fields.get("x-paca-tenant-id") == config.tenant
                        and fields.get("x-paca-execution-id") == execution,
                        "effect_lookup_headers_invalid")
            except (ValueError, TypeError, RecursionError):
                return Response(status_code=400)

            try:
                async with asyncio.timeout(5):
                    async for chunk in request.stream():
                        if chunk:
                            return Response(status_code=400)
            except Exception:
                return Response(status_code=400)

            def read_evidence():
                with transaction() as conn:
                    row = conn.execute(
                        """SELECT request_digest,status,key_id,sealed_body
                           FROM paca_effect_receiver.receipts
                           WHERE execution_id=%s::uuid AND tenant_id=%s""",
                        (execution, config.tenant),
                    ).fetchone()
                    if row is None or any(value is None for value in row):
                        return None
                    digest, status, key_id, sealed = row
                    # Verify the encrypted receipt without exposing result content.
                    result = config.cipher.open(claims, digest, status, key_id, bytes(sealed))
                    parse_success_body(status, result)
                    return json.dumps({"v": 1, "execution_id": execution, "tenant_id": config.tenant,
                                       "state": "committed", "request_digest": digest, "status_code": status},
                                      sort_keys=True, separators=(",", ":")).encode("ascii")

            try:
                body = await run_in_threadpool(read_evidence)
                # A delayed proof is not returned past the signed lookup window.
                if int(time.time()) >= claims["exp"]:
                    return Response(status_code=503)
            except Exception:
                return Response(status_code=503)
            if body is None:
                # Absence is NOT proof of no effect and never authorizes a retry.
                return Response(status_code=404, headers={"Cache-Control": "no-store"})
            return Response(body, media_type="application/json",
                            headers={"X-PACA-Effect-Lookup-Proof": lookup_proof(config.lookup_key, envelope, body),
                                     "Cache-Control": "no-store"})
        finally:
            admission.release()
    return endpoint


def create_receiver():
    profile = os.environ.get("PACA_EFFECT_RECEIVER_PROFILE")
    require(profile in {"enterprise-transactional", "enterprise-transactional-ha"},
            "enterprise_receiver_explicit_profile_required")
    # Both profiles are real customer-owned integrations, not dev fallbacks.
    verify_gateway_host()
    config = ReceiverConfig.parse(decode_strict_json(_protected_file(
        os.environ.get("PACA_EFFECT_RECEIVER_CONFIG_FILE", ""), secret=True)))
    dsn = os.environ.get("PACA_EFFECT_RECEIVER_DATABASE_URL", "")
    validate_dsn(dsn, config)
    ha = EffectReceiverHA.from_env()
    if ha is not None:
        require(ha.cluster_id == config.cluster and ha.expected_database == config.database,
                "enterprise_receiver_ha_identity_mismatch")
        pool = ha.pool(dsn, max_size=config.max_in_flight)
    else:
        pool = ConnectionPool(dsn, min_size=0, max_size=config.max_in_flight, open=False,
                              max_waiting=config.max_in_flight * 2, timeout=5, max_idle=60,
                              kwargs={"row_factory": tuple_row, "autocommit": False, "connect_timeout": 5,
                                      "gssencmode": "disable", "target_session_attrs": "read-write"})

    @contextmanager
    def transaction():
        if ha is not None:
            with ha.transaction(pool) as conn:
                verify_runtime(conn, config, sync_mode="remote_apply")
                yield conn
                verify_runtime(conn, config, sync_mode="remote_apply")
            return
        with pool.connection() as conn:
            notices = []

            def notice(diag):
                if diag.severity_nonlocalized in ("WARNING", "ERROR", "FATAL", "PANIC"):
                    notices.append(True)

            conn.add_notice_handler(notice)
            try:
                with conn.transaction():
                    conn.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
                    conn.execute("SET LOCAL search_path=pg_catalog")
                    conn.execute("SET LOCAL row_security=on")
                    conn.execute("SET LOCAL synchronous_commit='on'")
                    conn.execute("SET LOCAL statement_timeout='15s'")
                    conn.execute("SET LOCAL lock_timeout='5s'")
                    conn.execute("SET LOCAL idle_in_transaction_session_timeout='20s'")
                    verify_runtime(conn, config, sync_mode="on")
                    yield conn
                    verify_runtime(conn, config, sync_mode="on")
                    # Also flush WAL preceding a visible receipt lookup/replay.
                    require(conn.execute("SELECT public.paca_ha_barrier()").fetchone() == (True,),
                            "enterprise_receiver_barrier_failed")
                    require(not notices, "enterprise_receiver_acknowledgement_ambiguous")
                require(not notices, "enterprise_receiver_acknowledgement_ambiguous")
            except BaseException:
                conn.close()
                raise
            finally:
                if not conn.closed:
                    conn.remove_notice_handler(notice)

    def authenticate(token):
        return hmac.compare_digest(token, config.bearer.hex())

    @asynccontextmanager
    async def lifespan(_app):
        try:
            pool.open(wait=True, timeout=10)
            with transaction() as conn:
                for route in config.routes:
                    verify_function(conn, route)
                verify_no_alternate_db_access(conn, config)
            yield
        finally:
            pool.close()
            if ha is not None:
                ha.authority.close()

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None,
                  redirect_slashes=False)
    admission = BoundedSemaphore(config.max_in_flight)
    for route in config.routes:
        app.add_api_route(route.path, local_effect_endpoint(
            method=route.method, path=route.path, tenant=config.tenant, action=route.action,
            resource="{resource_id}", key=config.signing, cipher=config.cipher,
            authenticate_service=authenticate, connection=pool.connection,
            handler=handler_for(route), resource_template=True,
            ha_transaction=transaction, shared_admission=admission,
        ), methods=[route.method])
    app.add_api_route("/v1/paca/receipts/{execution_id}", lookup_endpoint(config, transaction, admission),
                      methods=["GET"])

    @app.get("/readyz", include_in_schema=False)
    def ready():
        if not admission.acquire(blocking=False):
            return Response(status_code=503)
        try:
            with transaction() as conn:
                conn.execute("SELECT 1")
            return {"ready": True}
        except Exception:
            return Response(status_code=503)
        finally:
            admission.release()

    return app
