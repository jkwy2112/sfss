# SFSS v2 PostgreSQL schema (design draft)

> **注意（schema v13）**：LDAP 认证与 LDAP 目录同步已从 SFSS 移除，登录统一经 Keycloak SSO（`SFSS_AUTH_BACKEND=oidc`）。本文中涉及 LDAPS/LDAP 的配置步骤已失效，待按 SSO 改写；历史记录部分保持原样。

`001_multi_zone.sql` creates the initial, independent `sfss_v2` schema. It does
not alter or migrate the current SQLite database, and there is no v2 HTTP,
worker runtime deployed. The optional HTTP factory and repositories can be
composed for metadata tests but have no production ingress/login adapter.
`src/sfss/pg_jobs.py` provides
transactional enqueue/outbox and owner/generation/expiry-bound job leases for
the new schema, independently of the existing queue. This is **not deployed or ready for
production**.

Review the SQL and select an explicitly named, new PostgreSQL database before
applying it. Example invocation (the database must already exist):

```sh
psql --no-psqlrc --set ON_ERROR_STOP=1 --dbname='postgresql://.../sfss_v2_new' \
  --file=deploy/postgresql/001_multi_zone.sql
```

Do not run this against a live or existing SFSS database. Do not automate
execution as part of application startup or deployment. PostgreSQL rolls the
transaction back on SQL errors. The script records `001_multi_zone` in
`sfss_v2.schema_migration` and deliberately rejects a second application; it
is not idempotent. Recovery from a partial/failed attempt must be investigated
and performed deliberately rather than bypassing the ledger.

The deferred composite foreign key from `channel(id, active_policy_id)` to
`policy_version(channel_id, id)` resolves the policy/channel creation cycle
while requiring the active policy to belong to that channel at transaction
commit. Transfers similarly bind their zones to the selected channel and their
policy to that channel. Group grants are intentionally absent; grants are
direct to principals only. Principal identity mapping to the existing AD
integration remains to be designed and implemented.

## Transfer creation adapter

Apply `002_transfer_creation.sql` after `001_multi_zone.sql` for the metadata
repository in `src/sfss/pg_transfers.py`. It adds transfer filename/size/purpose
and source-scoped creation idempotency records. Existing v2 rows may have NULL
metadata; this is not an implicit import of v1 SQLite files.

`Repository.list_channels` only exposes channels where the owner has both send
and receive grants and the source session/token is authorized to send.
`Repository.create_transfer` creates the transfer, upload session, idempotency
record and audit entry atomically. The current policy must explicitly include
a positive integer `restrictions.max_bytes`; incomplete policies fail closed.
File content, upload completion and scanner dispatch are separate future steps.

The caller must authenticate the gateway certificate and user/session before
calling the repository. Certificate strings or Principal objects supplied by a
browser are never trusted. The repository rechecks current database enablement,
scope and channel grants under locks, including on idempotency replay. Current
locking deliberately serializes a user's creations and locks all configured
zones in ID order; evaluate throughput before expanding to many regions/users.

The transfer suite (`test_pg_transfers.py`) passes 15 real PostgreSQL tests,
including simultaneous idempotent requests, authorization revocation in both
transaction orders, disabled-channel replay, and audit-failure rollback.

## Human sessions and optional ASGI metadata API

Apply `003_zone_sessions.sql` after 002 in the complete installation. It depends
only on 001, so isolated session tests can apply 001 + 003. `PostgresSessions`
stores only token hashes, binds human sessions to zones/backends, checks TTL/idle
and live enablement, and serializes per-user session limits. Session issuance
requires prior trusted identity verification; no password, LDAP or OIDC login
is implemented by this module. Administrative revocation separately records the
actual actor and target; caller-side management authorization remains required.

`sfss.api_v2.create_app` offers `/v2/context`, `/v2/channels`, POST
`/v2/transfers`, and optional upload query/part/completion routes. Without a trusted server-injected gateway resolver it rejects
requests. It never selects a gateway from client headers. It supports human
sessions and Cookie CSRF checks, but does not start a listener or implement
production mTLS ingress. See `docs/MULTI_ZONE_INGRESS_CONTRACT.md`.

The isolated Python 3.12 ASGI dependencies are pinned in
`requirements-v2-dev.txt`, including `pgserver==0.1.4` for isolated real
PostgreSQL tests. These are development dependencies, not additions to the
existing Python >=3.12 core baseline.

## File upload adapter

Inject `UploadService(connect, LocalBlobStore(private_root))` as `upload_service`
to enable the content routes. The existing three migrations support this layer;
no additional migration is needed. The storage root must be an absolute,
non-symlink, private directory owned by the service user. Never expose the root
as static web content.

Part requests use `application/octet-stream`, one exact `Content-Length` and
`X-Part-SHA256`. Individual parts are limited to the 4 MiB upload plan. The
adapter authorizes before reading a bounded temporary stream and reauthorizes
before registering the stored part. Completing with `{"sha256":"..."}` verifies
all parts and commits Artifact, completed UploadSession, pending_scan Transfer,
Job, Outbox and audit together. It does not run a scanner or release a file.

`test_v2_http_file_flow.py` passes seven real HTTP-adapter/file/PostgreSQL
integration tests, including rollback and tampering. The fixed test gateway
resolver is injected; this is not real mTLS or LDAP authentication validation.
Missing storage files/I/O failures return 503, while digest/length integrity
failures return 422. Candidate files may remain after uncertain database
commit; reference-aware garbage collection and production quotas are pending.
See `docs/MULTI_ZONE_FILE_LIFECYCLE.md` for the failure model and remaining
production resource limits.

## Local integration validation

The migration was applied to a fresh temporary PostgreSQL **16.2** cluster
provided by `pgserver==0.1.4`, using Python 3.12 and `psycopg[binary]==3.3.9`.
`tests/test_postgresql_v2.py` exercises real foreign keys, immutable policies
and transfer bindings, scan/artifact and approval digest bindings, rollback,
outbox idempotency, concurrent claims and stale/expired worker fencing.
The optional tests skip when pgserver/psycopg are absent; a skipped run is not
PostgreSQL validation. The test cluster is freshly created and stopped/removed
after the suite; no existing database connection is accepted by the tests.

```sh
uv venv --python 3.12 /tmp/opencode/sfss-v2-pg-venv
uv pip install --python /tmp/opencode/sfss-v2-pg-venv/bin/python \
  pgserver==0.1.4 'psycopg[binary]==3.3.9'
PYTHONPATH=src /tmp/opencode/sfss-v2-pg-venv/bin/python -m unittest discover \
  -s tests -p test_postgresql_v2.py -v
```

This validates a local development cluster, not a production PostgreSQL version,
HA configuration or deployed workload. Before deployment, state-transition
enforcement, per-part bounds/aggregate size checks, release authorization under
locks, audit integrity/anchoring, and runtime database roles still need
implementation and integration validation. The audit table alone is not a
replacement for the existing audit integrity mechanism. SQL migrations must
run under a separate migration role; runtime workers must not own the schema.
