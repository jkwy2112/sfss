import json
import hashlib
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional


class MutationConflictError(RuntimeError):
    """A guarded mutation no longer matched its security precondition."""


class Store:
    # Version 3 replaces project scoping with personal user spaces,
    # platform-level approver roles, and global transfer policies.
    SCHEMA_VERSION = 16

    def __init__(self, path: Path, read_only: bool = False):
        self.path = path.resolve() if read_only else path
        self.read_only = read_only
        self._lock = threading.RLock()
        if read_only:
            if not self.path.is_file(): raise RuntimeError("database does not exist for read-only access")
            self._validate_read_only_schema()
            return
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.parent.chmod(0o700)
        self.initialize()
        self.path.chmod(0o600)

    def connect(self):
        if self.read_only:
            connection = sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True, timeout=15)
        else:
            connection = sqlite3.connect(str(self.path), timeout=15)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        if self.read_only:
            connection.execute("PRAGMA query_only=ON")
            return connection
        connection.execute("PRAGMA journal_mode=WAL")
        # systemd supplies UMask=0077 in production, but keep SQLite sidecars
        # private even in local/manual launches with a permissive process umask.
        for candidate in (self.path, Path(str(self.path) + "-wal"), Path(str(self.path) + "-shm")):
            if candidate.exists(): candidate.chmod(0o600)
        return connection

    def _validate_read_only_schema(self):
        with self.connect() as db:
            tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if "schema_metadata" not in tables:
                raise RuntimeError("database schema metadata is missing; read-only verification cannot migrate it")
            row = db.execute("SELECT version FROM schema_metadata WHERE id=1").fetchone()
            if not row or row[0] != self.SCHEMA_VERSION:
                found = row[0] if row else "missing"
                raise RuntimeError(
                    f"database schema version {found} does not match supported version {self.SCHEMA_VERSION}")

    def initialize(self):
        retired_ldap_sync = None
        with self.connect() as db:
            existing_tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if "schema_metadata" in existing_tables:
                row = db.execute("SELECT version FROM schema_metadata WHERE id=1").fetchone()
                if row and row[0] > self.SCHEMA_VERSION:
                    raise RuntimeError(
                        f"database schema version {row[0]} is newer than supported version {self.SCHEMA_VERSION}")
                if row and row[0] < 3:
                    raise RuntimeError(
                        f"database schema version {row[0]} predates the personal-space model; "
                        "project-scoped databases cannot be migrated automatically. Back up the "
                        "old data directory and initialize a fresh one.")
                # v4 → v5：动态区域/通道策略/企微工作流管理表（管理员 CRUD 用）
            audit_chain_is_new = "audit_chain" not in existing_tables
            db.executescript("""
            CREATE TABLE IF NOT EXISTS schema_metadata (
              id INTEGER PRIMARY KEY CHECK(id=1),
              version INTEGER NOT NULL,
              updated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS users (
              username TEXT PRIMARY KEY, global_admin INTEGER NOT NULL DEFAULT 0,
              approver INTEGER NOT NULL DEFAULT 0,
              principal_type TEXT NOT NULL DEFAULT 'human' CHECK(principal_type IN ('human','service')),
              enabled INTEGER NOT NULL DEFAULT 1
            );
            CREATE TABLE IF NOT EXISTS objects (
              id TEXT PRIMARY KEY,
              uploader TEXT NOT NULL REFERENCES users(username),
              filename TEXT NOT NULL,
              size INTEGER NOT NULL,
              sha256 TEXT NOT NULL,
              media_type TEXT NOT NULL,
              type_known INTEGER NOT NULL,
              type_conflict INTEGER NOT NULL,
              state TEXT NOT NULL CHECK(state IN ('pending_scan','scanning','quarantined','released','rejected','expired')),
              storage_path TEXT NOT NULL,
              created_at INTEGER NOT NULL,
              updated_at INTEGER NOT NULL,
              expires_at INTEGER NOT NULL,
              integrity_mtime_ns INTEGER,
              integrity_ctime_ns INTEGER,
              cancel_requested INTEGER NOT NULL DEFAULT 0,
              scan_detail TEXT NOT NULL DEFAULT '[]'
            );
            CREATE TABLE IF NOT EXISTS audit_events (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              timestamp INTEGER NOT NULL,
              request_id TEXT NOT NULL,
              actor TEXT NOT NULL,
              action TEXT NOT NULL,
              object_id TEXT,
              outcome TEXT NOT NULL,
              source_zone TEXT NOT NULL,
              remote_addr TEXT NOT NULL,
              details TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit_chain (
              event_id INTEGER PRIMARY KEY REFERENCES audit_events(id),
              prev_hash TEXT NOT NULL,
              event_hash TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS local_accounts (
              username TEXT PRIMARY KEY REFERENCES users(username),
              password_salt TEXT NOT NULL,
              password_hash TEXT NOT NULL,
              enabled INTEGER NOT NULL DEFAULT 1,
              updated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS system_config (
              key TEXT PRIMARY KEY,
              value TEXT NOT NULL,
              updated_at INTEGER NOT NULL,
              updated_by TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS auth_sessions (
              token_hash TEXT PRIMARY KEY,
              username TEXT NOT NULL REFERENCES users(username),
              auth_backend TEXT NOT NULL DEFAULT 'legacy' CHECK(auth_backend IN ('local','oidc','legacy')),
              zone TEXT NOT NULL DEFAULT 'legacy',
              created_at INTEGER NOT NULL,
              expires_at INTEGER NOT NULL,
              last_seen_at INTEGER NOT NULL,
              revoked INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS auth_sessions_expiry_idx ON auth_sessions(expires_at,revoked);
            CREATE TABLE IF NOT EXISTS service_tokens (
              id TEXT PRIMARY KEY,
              token_hash TEXT NOT NULL UNIQUE,
              label TEXT NOT NULL,
              username TEXT NOT NULL REFERENCES users(username),
              zone TEXT NOT NULL,
              permissions TEXT NOT NULL,
              created_at INTEGER NOT NULL,
              expires_at INTEGER NOT NULL,
              last_used_at INTEGER,
              created_by TEXT NOT NULL,
              revoked INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS service_tokens_lookup_idx ON service_tokens(token_hash,revoked,expires_at);
            CREATE TABLE IF NOT EXISTS integration_nonces (
              nonce TEXT PRIMARY KEY,
              payload_hash TEXT NOT NULL,
              expires_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS integration_nonces_expiry_idx ON integration_nonces(expires_at);
            CREATE TABLE IF NOT EXISTS approval_callback_events (
              event_id TEXT PRIMARY KEY,
              approval_id TEXT NOT NULL,
              payload_hash TEXT NOT NULL,
              decision TEXT NOT NULL CHECK(decision IN ('approved','rejected')),
              actor TEXT NOT NULL,
              received_at INTEGER NOT NULL,
              outcome TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS outbound_policy (
              id INTEGER PRIMARY KEY CHECK(id=1),
              enabled INTEGER NOT NULL DEFAULT 0,
              allowed_classifications TEXT NOT NULL DEFAULT '["GDS","FPGA_BITFILE","GENERAL"]',
              approval_provider TEXT NOT NULL DEFAULT 'local',
              approval_timeout_hours INTEGER NOT NULL DEFAULT 72,
              download_ttl_hours INTEGER NOT NULL DEFAULT 168,
              updated_at INTEGER NOT NULL,
              updated_by TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS network_policy (
              id INTEGER PRIMARY KEY CHECK(id=1),
              inbound_upload_cidrs TEXT NOT NULL DEFAULT '["127.0.0.1/32","::1/128"]',
              outbound_upload_cidrs TEXT NOT NULL DEFAULT '["127.0.0.1/32","::1/128"]',
              updated_at INTEGER NOT NULL,
              updated_by TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS outbound_transfers (
              id TEXT PRIMARY KEY,
              uploader TEXT NOT NULL REFERENCES users(username),
              filename TEXT NOT NULL,
              size INTEGER NOT NULL,
              sha256 TEXT NOT NULL,
              media_type TEXT NOT NULL,
              type_known INTEGER NOT NULL,
              type_conflict INTEGER NOT NULL,
              classification TEXT,
              state TEXT NOT NULL CHECK(state IN ('pending_scan','scanning','quarantined','classified','pending_approval','approved','approval_rejected','released_to_green','expired')),
              storage_path TEXT NOT NULL,
              scan_detail TEXT NOT NULL DEFAULT '[]',
              approval_provider TEXT NOT NULL DEFAULT 'local',
              approval_id TEXT,
              approval_actor TEXT,
              approval_comment TEXT,
              retention_expires_at INTEGER,
              created_at INTEGER NOT NULL,
               updated_at INTEGER NOT NULL,
               approval_expires_at INTEGER,
               download_expires_at INTEGER
               ,integrity_mtime_ns INTEGER
               ,integrity_ctime_ns INTEGER
               ,purpose TEXT NOT NULL DEFAULT ''
               ,cancel_requested INTEGER NOT NULL DEFAULT 0
             );
            CREATE TABLE IF NOT EXISTS upload_sessions (
              id TEXT PRIMARY KEY,
              actor TEXT NOT NULL REFERENCES users(username),
              direction TEXT NOT NULL CHECK(direction IN ('inbound','outbound')),
              filename TEXT NOT NULL,
              total_size INTEGER NOT NULL,
              chunk_size INTEGER NOT NULL,
              expected_sha256 TEXT,
              purpose TEXT NOT NULL DEFAULT '',
              state TEXT NOT NULL CHECK(state IN ('uploading','completing','completed','cancelled','expired')),
              object_id TEXT,
              created_at INTEGER NOT NULL,
              updated_at INTEGER NOT NULL,
              expires_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS objects_created_id_idx
              ON objects(created_at DESC,id DESC);
            CREATE INDEX IF NOT EXISTS objects_uploader_created_id_idx
              ON objects(uploader,created_at DESC,id DESC);
            CREATE INDEX IF NOT EXISTS outbound_created_id_idx
              ON outbound_transfers(created_at DESC,id DESC);
            CREATE INDEX IF NOT EXISTS outbound_uploader_created_id_idx
              ON outbound_transfers(uploader,created_at DESC,id DESC);
            CREATE TABLE IF NOT EXISTS upload_parts (
              upload_id TEXT NOT NULL REFERENCES upload_sessions(id) ON DELETE CASCADE,
              part_number INTEGER NOT NULL,
              offset INTEGER NOT NULL,
              size INTEGER NOT NULL,
              sha256 TEXT NOT NULL,
              storage_path TEXT NOT NULL,
              completed_at INTEGER NOT NULL,
              PRIMARY KEY(upload_id,part_number)
            );
            CREATE INDEX IF NOT EXISTS upload_sessions_expiry_idx ON upload_sessions(state,expires_at);
            CREATE TABLE IF NOT EXISTS scan_jobs (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              kind TEXT NOT NULL CHECK(kind IN ('scan_object','scan_outbound')),
              object_id TEXT NOT NULL,
              state TEXT NOT NULL CHECK(state IN ('queued','running','cancelled','completed','failed')),
              attempts INTEGER NOT NULL DEFAULT 0,
              available_at INTEGER NOT NULL,
              lease_until INTEGER,
              lease_owner TEXT,
              created_at INTEGER NOT NULL,
              updated_at INTEGER NOT NULL,
              last_error TEXT NOT NULL DEFAULT ''
            );
            CREATE UNIQUE INDEX IF NOT EXISTS scan_jobs_active_idx
              ON scan_jobs(kind,object_id) WHERE state IN ('queued','running','cancelled');
            CREATE INDEX IF NOT EXISTS scan_jobs_claim_idx ON scan_jobs(state,available_at,lease_until,id);
            CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_events
            BEGIN SELECT RAISE(ABORT, 'audit events are append-only'); END;
            CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_events
            BEGIN SELECT RAISE(ABORT, 'audit events are append-only'); END;
            CREATE TRIGGER IF NOT EXISTS audit_chain_no_update BEFORE UPDATE ON audit_chain
            BEGIN SELECT RAISE(ABORT, 'audit chain is append-only'); END;
            CREATE TRIGGER IF NOT EXISTS audit_chain_no_delete BEFORE DELETE ON audit_chain
            BEGIN SELECT RAISE(ABORT, 'audit chain is append-only'); END;
            """)

            # ---- schema v5：区域容器 / 托管区域 / 通道策略 / 企微工作流 ----
            db.executescript("""
            CREATE TABLE IF NOT EXISTS zone_containers (
              name TEXT PRIMARY KEY,
              physical_interface TEXT NOT NULL,
              subnet TEXT NOT NULL DEFAULT '',
              gateway_address TEXT NOT NULL DEFAULT '',
              description TEXT NOT NULL DEFAULT '',
              created_at INTEGER NOT NULL,
              updated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS managed_zones (
              id TEXT PRIMARY KEY,
              display_name TEXT NOT NULL,
              kind TEXT NOT NULL CHECK(kind IN ('data', 'management')),
              capabilities TEXT NOT NULL DEFAULT '[]',
              gateway_cn TEXT NOT NULL,
              container_name TEXT NOT NULL REFERENCES zone_containers(name) ON DELETE RESTRICT,
              enabled INTEGER NOT NULL DEFAULT 1,
              created_at INTEGER NOT NULL,
              updated_at INTEGER NOT NULL
            );
            -- 区域显示名：管理台上可改（v14）。不放进 system_config，因为那张表计入配置指纹，
            -- 页面上改个名字不应该让生产部署的数据面关闭。
            CREATE TABLE IF NOT EXISTS zone_display_names (
              zone_id TEXT PRIMARY KEY,
              display_name TEXT NOT NULL,
              updated_at INTEGER NOT NULL,
              updated_by TEXT NOT NULL
            );
            -- 审批流程（v15）：独立于企业微信的平台内多级审批，只用于外发。流程在管理台配置并存在这里；
            -- 每次外发申请在发起时保存一份流程快照，之后的修改不影响进行中的申请。
            CREATE TABLE IF NOT EXISTS approval_workflows (
              id INTEGER PRIMARY KEY CHECK(id=1),
              enabled INTEGER NOT NULL DEFAULT 0,
              name TEXT NOT NULL DEFAULT '',
              remind_after_minutes INTEGER NOT NULL DEFAULT 0,
              remind_repeat_minutes INTEGER NOT NULL DEFAULT 0,
              email_notify INTEGER NOT NULL DEFAULT 0,
              smtp_host TEXT NOT NULL DEFAULT '',
              smtp_port INTEGER NOT NULL DEFAULT 587,
              smtp_security TEXT NOT NULL DEFAULT 'starttls' CHECK(smtp_security IN ('starttls','ssl')),
              smtp_username TEXT NOT NULL DEFAULT '',
              smtp_sender TEXT NOT NULL DEFAULT '',
              portal_url TEXT NOT NULL DEFAULT '',
              updated_at INTEGER NOT NULL DEFAULT 0,
              updated_by TEXT NOT NULL DEFAULT 'system'
            );
            CREATE TABLE IF NOT EXISTS approval_levels (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              workflow_id INTEGER NOT NULL REFERENCES approval_workflows(id) ON DELETE CASCADE,
              level_order INTEGER NOT NULL,
              name TEXT NOT NULL DEFAULT '',
              UNIQUE(workflow_id, level_order)
            );
            CREATE TABLE IF NOT EXISTS approval_level_approvers (
              level_id INTEGER NOT NULL REFERENCES approval_levels(id) ON DELETE CASCADE,
              username TEXT NOT NULL,
              PRIMARY KEY(level_id, username)
            );
            -- 审批级别名称（v16）：管理台配置流程时，各级别从这张表里选名称，不再手写。名称可以先定义而不被
            -- 任何流程使用；进行中的申请用的是发起时的快照，改这里不影响它们。不计入配置指纹。
            CREATE TABLE IF NOT EXISTS approval_level_names (
              name TEXT PRIMARY KEY,
              created_at INTEGER NOT NULL,
              created_by TEXT NOT NULL DEFAULT 'system'
            );
            -- 企业微信账号绑定码（v16）：管理员为某个账号生成一次性绑定码，本人用自己的企业微信向审批连接器的
            -- 机器人发“绑定 <码>”，连接器把码与来源账号回传，核心据此把这个企业微信账号记到这个用户上。
            -- 码只能用一次、十分钟内有效；这样不需要管理员事先知道每个人的企业微信账号标识。
            -- 飞书不在这里：它按账号邮箱定位（approval_notify.channel_for），不签发绑定码。
            CREATE TABLE IF NOT EXISTS approval_im_bindings (
              code TEXT PRIMARY KEY,
              username TEXT NOT NULL,
              channel TEXT NOT NULL,
              created_at INTEGER NOT NULL,
              expires_at INTEGER NOT NULL,
              used_at INTEGER NOT NULL DEFAULT 0,
              event_id TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS approval_requests (
              id TEXT PRIMARY KEY REFERENCES outbound_transfers(id) ON DELETE CASCADE,
              snapshot TEXT NOT NULL,
              current_level INTEGER NOT NULL DEFAULT 1,
              state TEXT NOT NULL CHECK(state IN ('pending','approved','rejected','expired')),
              level_entered_at INTEGER NOT NULL,
              reminded_count INTEGER NOT NULL DEFAULT 0,
              last_reminded_at INTEGER NOT NULL DEFAULT 0,
              created_at INTEGER NOT NULL,
              updated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS approval_steps (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              request_id TEXT NOT NULL REFERENCES approval_requests(id) ON DELETE CASCADE,
              level_order INTEGER NOT NULL,
              username TEXT NOT NULL,
              decision TEXT NOT NULL CHECK(decision IN ('approved','rejected')),
              comment TEXT NOT NULL DEFAULT '',
              created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS approval_notifications (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              request_id TEXT NOT NULL REFERENCES approval_requests(id) ON DELETE CASCADE,
              kind TEXT NOT NULL,
              dedup_key TEXT NOT NULL UNIQUE,
              recipient TEXT NOT NULL,
              email TEXT NOT NULL DEFAULT '',
              queued_at INTEGER NOT NULL,
              attempts INTEGER NOT NULL DEFAULT 0,
              next_attempt_at INTEGER NOT NULL DEFAULT 0,
              sent_at INTEGER NOT NULL DEFAULT 0,
              error TEXT NOT NULL DEFAULT ''
            );
            -- 驳回后修改重提：新申请指向被驳回的原申请
            CREATE TABLE IF NOT EXISTS outbound_links (
              id TEXT PRIMARY KEY REFERENCES outbound_transfers(id) ON DELETE CASCADE,
              supersedes_id TEXT NOT NULL,
              created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS channel_policies (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              priority INTEGER NOT NULL DEFAULT 0,
              source_zone TEXT NOT NULL,
              destination_zone TEXT NOT NULL,
              action TEXT NOT NULL CHECK(action IN ('allow', 'deny')),
              required_scanners TEXT NOT NULL DEFAULT '["clamav"]',
              approval_required INTEGER NOT NULL DEFAULT 0,
              approval_provider TEXT NOT NULL DEFAULT 'local',
              ttl_seconds INTEGER NOT NULL DEFAULT 86400,
              source_cidrs TEXT NOT NULL DEFAULT '["0.0.0.0/0"]',
              enabled INTEGER NOT NULL DEFAULT 1,
              created_at INTEGER NOT NULL,
              updated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS wecom_workflows (
              id TEXT PRIMARY KEY,
              name TEXT NOT NULL,
              template_id TEXT NOT NULL,
              corp_id TEXT NOT NULL DEFAULT '',
              agent_id TEXT NOT NULL DEFAULT '',
              secret_file TEXT NOT NULL DEFAULT '',
              enabled INTEGER NOT NULL DEFAULT 1,
              created_at INTEGER NOT NULL,
              updated_at INTEGER NOT NULL
            );
            """)
            user_columns = {row[1] for row in db.execute("PRAGMA table_info(users)")}
            if "principal_type" not in user_columns:
                db.execute("ALTER TABLE users ADD COLUMN principal_type TEXT NOT NULL DEFAULT 'human'")
            if "enabled" not in user_columns:
                db.execute("ALTER TABLE users ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1")
            if "approver" not in user_columns:
                db.execute("ALTER TABLE users ADD COLUMN approver INTEGER NOT NULL DEFAULT 0")
            # v11 → v12：移除内置 LDAP 目录同步（用户与审批员身份改由 Keycloak 等外部 IdP 负责）。
            # 幂等清理旧库残留：状态表（含旧版 bind_secret）、users.ldap_synced 标记、ldap_sync_* 配置键。
            # 这里只统计数量，不读取、不输出任何凭据；initialize() 提交后写一条审计。
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='ldap_sync_state'").fetchone():
                retired_ldap_sync = {"state_rows": db.execute("SELECT COUNT(*) FROM ldap_sync_state").fetchone()[0],
                                     "legacy_credentials": db.execute(
                                         "SELECT COUNT(*) FROM ldap_sync_state WHERE bind_secret!=''").fetchone()[0]}
                db.execute("DROP TABLE ldap_sync_state")
            if "ldap_synced" in {row[1] for row in db.execute("PRAGMA table_info(users)")}:
                if sqlite3.sqlite_version_info < (3, 35, 0):
                    raise RuntimeError("removing the retired LDAP sync column requires SQLite 3.35 or newer")
                retired_ldap_sync = {**(retired_ldap_sync or {}), "synced_users": db.execute(
                    "SELECT COUNT(*) FROM users WHERE ldap_synced=1").fetchone()[0]}
                db.execute("ALTER TABLE users DROP COLUMN ldap_synced")
            stale_ldap_keys = db.execute("SELECT COUNT(*) FROM system_config WHERE key LIKE 'ldap_sync_%'").fetchone()[0]
            if stale_ldap_keys:
                db.execute("DELETE FROM system_config WHERE key LIKE 'ldap_sync_%'")
                retired_ldap_sync = {**(retired_ldap_sync or {}), "config_keys": stale_ldap_keys}
            # v12 → v13：移除 LDAP 认证后端，auth_sessions.auth_backend 的 CHECK 去掉 ldap
            # （v11 曾加入 oidc）。表重建，幂等；仍停留在 v10 形状的旧库一并收敛。
            # LDAP 后端的会话已无法通过认证，先删除再迁移；重建后补回过期索引。
            auth_sess_sql = db.execute(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='auth_sessions'").fetchone()
            if auth_sess_sql and ("'ldap'" in auth_sess_sql[0] or "'oidc'" not in auth_sess_sql[0]):
                if "auth_backend" in {row[1] for row in db.execute("PRAGMA table_info(auth_sessions)")}:
                    db.execute("DELETE FROM auth_sessions WHERE auth_backend='ldap'")
                db.execute("ALTER TABLE auth_sessions RENAME TO auth_sessions_v12")
                db.execute("""CREATE TABLE auth_sessions (
                  token_hash TEXT PRIMARY KEY,
                  username TEXT NOT NULL REFERENCES users(username),
                  auth_backend TEXT NOT NULL DEFAULT 'legacy' CHECK(auth_backend IN ('local','oidc','legacy')),
                  zone TEXT NOT NULL DEFAULT 'legacy',
                  created_at INTEGER NOT NULL,
                  expires_at INTEGER NOT NULL,
                  last_seen_at INTEGER NOT NULL,
                  revoked INTEGER NOT NULL DEFAULT 0
                )""")
                db.execute("INSERT INTO auth_sessions SELECT * FROM auth_sessions_v12")
                db.execute("DROP TABLE auth_sessions_v12")
                db.execute("CREATE INDEX IF NOT EXISTS auth_sessions_expiry_idx ON auth_sessions(expires_at,revoked)")
            session_columns = {row[1] for row in db.execute("PRAGMA table_info(auth_sessions)")}
            if "auth_backend" not in session_columns:
                db.execute("ALTER TABLE auth_sessions ADD COLUMN auth_backend TEXT NOT NULL DEFAULT 'legacy'")
            if "zone" not in session_columns:
                db.execute("ALTER TABLE auth_sessions ADD COLUMN zone TEXT NOT NULL DEFAULT 'legacy'")
            nonce_columns = {row[1] for row in db.execute("PRAGMA table_info(integration_nonces)")}
            if "payload_hash" not in nonce_columns:
                db.execute("ALTER TABLE integration_nonces ADD COLUMN payload_hash TEXT NOT NULL DEFAULT ''")
            outbound_columns = {row[1] for row in db.execute("PRAGMA table_info(outbound_transfers)")}
            if "retention_expires_at" not in outbound_columns:
                db.execute("ALTER TABLE outbound_transfers ADD COLUMN retention_expires_at INTEGER")
            object_columns = {row[1] for row in db.execute("PRAGMA table_info(objects)")}
            outbound_columns = {row[1] for row in db.execute("PRAGMA table_info(outbound_transfers)")}
            for column in ("integrity_mtime_ns", "integrity_ctime_ns"):
                if column not in object_columns:
                    db.execute(f"ALTER TABLE objects ADD COLUMN {column} INTEGER")
                if column not in outbound_columns:
                    db.execute(f"ALTER TABLE outbound_transfers ADD COLUMN {column} INTEGER")
            # v10：用户自行停止扫描的协作取消标记（扫描管线在每个阶段边界检查）
            for column in ("cancel_requested",):
                if column not in object_columns:
                    db.execute(f"ALTER TABLE objects ADD COLUMN {column} INTEGER NOT NULL DEFAULT 0")
                if column not in outbound_columns:
                    db.execute(f"ALTER TABLE outbound_transfers ADD COLUMN {column} INTEGER NOT NULL DEFAULT 0")
            scan_job_columns = {row[1] for row in db.execute("PRAGMA table_info(scan_jobs)")}
            if "lease_owner" not in scan_job_columns:
                db.execute("ALTER TABLE scan_jobs ADD COLUMN lease_owner TEXT")
            # v9 → v10：scan_jobs 的 state CHECK 加入 cancelled。SQLite 无法修改
            # CHECK 约束，对旧表整体重建（列结构在 lease_owner 迁移后一致，幂等：
            # 已含 cancelled 的新表跳过）。索引随 DROP 一并消失，随后重建。
            scan_job_sql = db.execute(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='scan_jobs'").fetchone()
            if scan_job_sql and "cancelled" not in scan_job_sql[0]:
                db.execute("ALTER TABLE scan_jobs RENAME TO scan_jobs_v9")
                db.execute("""CREATE TABLE scan_jobs (
                  id INTEGER PRIMARY KEY AUTOINCREMENT,
                  kind TEXT NOT NULL CHECK(kind IN ('scan_object','scan_outbound')),
                  object_id TEXT NOT NULL,
                  state TEXT NOT NULL CHECK(state IN ('queued','running','cancelled','completed','failed')),
                  attempts INTEGER NOT NULL DEFAULT 0,
                  available_at INTEGER NOT NULL,
                  lease_until INTEGER,
                  lease_owner TEXT,
                  created_at INTEGER NOT NULL,
                  updated_at INTEGER NOT NULL,
                  last_error TEXT NOT NULL DEFAULT ''
                )""")
                db.execute("INSERT INTO scan_jobs SELECT * FROM scan_jobs_v9")
                db.execute("DROP TABLE scan_jobs_v9")
                db.execute("CREATE UNIQUE INDEX IF NOT EXISTS scan_jobs_active_idx"
                           " ON scan_jobs(kind,object_id) WHERE state IN ('queued','running','cancelled')")
                db.execute("CREATE INDEX IF NOT EXISTS scan_jobs_claim_idx"
                           " ON scan_jobs(state,available_at,lease_until,id)")
            # v9 → v10：scan_jobs 新增 cancelled 状态；重建活跃唯一索引覆盖 cancelled，
            # 使已取消的扫描任务不可被重复提交或认领（幂等：索引名不变）。
            db.execute("DROP INDEX IF EXISTS scan_jobs_active_idx")
            db.execute("CREATE UNIQUE INDEX IF NOT EXISTS scan_jobs_active_idx"
                       " ON scan_jobs(kind,object_id) WHERE state IN ('queued','running','cancelled')")
            session_columns = {row[1] for row in db.execute("PRAGMA table_info(upload_sessions)")}
            if "purpose" not in session_columns:
                db.execute("ALTER TABLE upload_sessions ADD COLUMN purpose TEXT NOT NULL DEFAULT ''")
            if "purpose" not in outbound_columns:
                db.execute("ALTER TABLE outbound_transfers ADD COLUMN purpose TEXT NOT NULL DEFAULT ''")
            # v3 -> v4：service_tokens.zone / auth_sessions.zone 的固定区域 CHECK 约束移除，
            # 区域合法性改由应用层区域注册表（zones.py）按部署清单校验。
            def _rebuild_without_zone_check(table: str, definition: str) -> None:
                schema_row = db.execute(
                    "SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (table,)
                ).fetchone()
                if not schema_row or "CHECK(zone IN ('green','red'" not in schema_row[0]:
                    return
                db.execute(f"CREATE TABLE {table}_v4 ({definition})")
                db.execute(f"INSERT INTO {table}_v4 SELECT * FROM {table}")
                db.execute(f"DROP TABLE {table}")
                db.execute(f"ALTER TABLE {table}_v4 RENAME TO {table}")

            _rebuild_without_zone_check("auth_sessions", """
                    token_hash TEXT PRIMARY KEY,
                    username TEXT NOT NULL REFERENCES users(username),
                    auth_backend TEXT NOT NULL DEFAULT 'legacy' CHECK(auth_backend IN ('local','oidc','legacy')),
                    zone TEXT NOT NULL DEFAULT 'legacy',
                    created_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    last_seen_at INTEGER NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0
            """)
            token_schema = db.execute(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='service_tokens'"
            ).fetchone()
            if token_schema and "CHECK(zone IN ('green','red'))" in token_schema[0]:
                db.execute("""CREATE TABLE service_tokens_v4 (
                    id TEXT PRIMARY KEY,
                    token_hash TEXT NOT NULL UNIQUE,
                    label TEXT NOT NULL,
                    username TEXT NOT NULL REFERENCES users(username),
                    zone TEXT NOT NULL,
                    permissions TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    last_used_at INTEGER,
                    created_by TEXT NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0
                )""")
                db.execute("INSERT INTO service_tokens_v4 SELECT * FROM service_tokens")
                db.execute("DROP TABLE service_tokens")
                db.execute("ALTER TABLE service_tokens_v4 RENAME TO service_tokens")
                db.execute("CREATE INDEX IF NOT EXISTS service_tokens_lookup_idx "
                           "ON service_tokens(token_hash,revoked,expires_at)")
            # v5 → v6：用户角色与区域绑定（在所有表创建之后执行）
            user_columns = {row[1] for row in db.execute("PRAGMA table_info(users)").fetchall()}
            if "role" not in user_columns:
                db.execute("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user'")
            if "allowed_zones" not in user_columns:
                db.execute("ALTER TABLE users ADD COLUMN allowed_zones TEXT NOT NULL DEFAULT '[]'")
            # v14 → v15：用户邮箱（审批等通知用）。经 SSO 登录时取自身份源的 email 声明，也可由管理员填写。
            if "email" not in user_columns:
                db.execute("ALTER TABLE users ADD COLUMN email TEXT NOT NULL DEFAULT ''")
            upload_columns = {row[1] for row in db.execute("PRAGMA table_info(upload_sessions)").fetchall()}
            if "supersedes" not in upload_columns:
                db.execute("ALTER TABLE upload_sessions ADD COLUMN supersedes TEXT")
                db.execute("UPDATE users SET role='admin' WHERE global_admin=1 AND role='user'")
                db.execute("UPDATE users SET role='approver' WHERE approver=1 AND role='user' AND global_admin=0")

            # v6 → v7：自定义角色
            db.execute("""CREATE TABLE IF NOT EXISTS custom_roles (
                id TEXT PRIMARY KEY,
                label TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                capabilities TEXT NOT NULL DEFAULT '[]',
                admin_pages TEXT NOT NULL DEFAULT '[]',
                can_approve INTEGER NOT NULL DEFAULT 0,
                can_transfer INTEGER NOT NULL DEFAULT 1,
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            )""")

            # v7 → v8：统一 roles 表（全部角色入库，不再区分内置/自定义）
            db.execute("""CREATE TABLE IF NOT EXISTS roles (
                id TEXT PRIMARY KEY,
                label TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                capabilities TEXT NOT NULL DEFAULT '[]',
                admin_pages TEXT NOT NULL DEFAULT '[]',
                can_approve INTEGER NOT NULL DEFAULT 0,
                can_transfer INTEGER NOT NULL DEFAULT 1,
                is_system INTEGER NOT NULL DEFAULT 0,
                enabled INTEGER NOT NULL DEFAULT 1,
                sort_order INTEGER NOT NULL DEFAULT 100,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            )""")
            # 种子数据：首次创建时写入默认角色（之后可自由修改/删除，is_system=1 的不可删除）
            if db.execute("SELECT COUNT(*) FROM roles").fetchone()[0] == 0:
                _now = int(time.time())
                _defaults = [
                    ("admin","平台管理员","全部管理权限，不可上传/下载文件","[]",'["*"]',1,0,1,1,_now,_now),
                    ("security_officer","安全管理员","管理策略/区域/通道/企微","[]",'["zone-mgmt","policy-mgmt","wecom-mgmt","governance-objects"]',1,0,0,2,_now,_now),
                    ("approver","审批员","审批外发文件","[]",'["governance-audit"]',1,0,0,3,_now,_now),
                    ("auditor","审计员","只读审计日志","[]",'["governance-audit","governance-scanners"]',0,0,0,4,_now,_now),
                    ("green_user","绿区用户","上传传入+下载已审批外发",'["inbound_upload","outbound_download"]',"[]",0,1,0,5,_now,_now),
                    ("red_user","红区用户","下载已放行传入+提交外发",'["inbound_download","outbound_upload"]',"[]",0,1,0,6,_now,_now),
                    ("user","普通用户","不限区域，全部传输能力",'["inbound_upload","inbound_download","outbound_upload","outbound_download"]',"[]",0,1,0,7,_now,_now),
                    ("service","服务身份","Agent 自动化，权限由令牌决定","[]","[]",0,1,0,8,_now,_now),
                ]
                for _r in _defaults:
                    db.execute("INSERT INTO roles(id,label,description,capabilities,admin_pages,can_approve,can_transfer,is_system,sort_order,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)", _r)
            # v15 → v16：审批级别改为从可自定义的名称列表里选。已有流程里的级别名称补进列表（幂等），
            # 升级后的流程打开时各级别都有对应的名称可选。
            db.execute("INSERT OR IGNORE INTO approval_level_names(name,created_at,created_by) "
                       "SELECT DISTINCT name,?,'system' FROM approval_levels WHERE workflow_id=1 AND name<>''",
                       (int(time.time()),))
            # v15 → v16（同一次升级）：审批通知的渠道。账号上记企业微信 / 飞书的账号标识与偏好的通知方式；
            # 流程上记启用了哪些 IM 渠道与处理页地址；每条通知记下发用的渠道、级别与一次性决定令牌。
            for table, column, definition in (
                    ("users", "wecom_userid", "TEXT NOT NULL DEFAULT ''"),
                    ("users", "feishu_userid", "TEXT NOT NULL DEFAULT ''"),
                    ("users", "notify_channel", "TEXT NOT NULL DEFAULT ''"),
                    ("approval_workflows", "wecom_notify", "INTEGER NOT NULL DEFAULT 0"),
                    ("approval_workflows", "feishu_notify", "INTEGER NOT NULL DEFAULT 0"),
                    ("approval_workflows", "decision_url", "TEXT NOT NULL DEFAULT ''"),
                    ("approval_notifications", "channel", "TEXT NOT NULL DEFAULT ''"),
                    ("approval_notifications", "level", "INTEGER NOT NULL DEFAULT 0"),
                    ("approval_notifications", "token", "TEXT NOT NULL DEFAULT ''"),
                    ("approval_im_bindings", "event_id", "TEXT NOT NULL DEFAULT ''")):
                if not self._column_exists(db, table, column):
                    db.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")
            db.execute("CREATE INDEX IF NOT EXISTS approval_notifications_token_idx ON approval_notifications(token)")
            db.execute("DELETE FROM approval_im_bindings WHERE expires_at<? AND used_at=0", (int(time.time()) - 86400,))

            # v8 → v9：修复 v8 迁移中途被打断导致的默认角色缺失（幂等补齐）
            _now2 = int(time.time())
            _repair = [
                ("admin","平台管理员","全部管理权限，不可上传/下载文件","[]",'["*"]',1,0,1,1),
                ("security_officer","安全管理员","管理策略/区域/通道/企微","[]",'["zone-mgmt","policy-mgmt","wecom-mgmt","governance-objects"]',1,0,0,2),
                ("approver","审批员","审批外发文件","[]",'["governance-audit"]',1,0,0,3),
                ("auditor","审计员","只读审计日志","[]",'["governance-audit","governance-scanners"]',0,0,0,4),
                ("green_user","绿区用户","上传传入+下载已审批外发",'["inbound_upload","outbound_download"]',"[]",0,1,0,5),
                ("red_user","红区用户","下载已放行传入+提交外发",'["inbound_download","outbound_upload"]',"[]",0,1,0,6),
                ("user","普通用户","不限区域，全部传输能力",'["inbound_upload","inbound_download","outbound_upload","outbound_download"]',"[]",0,1,0,7),
                ("service","服务身份","Agent 自动化，权限由令牌决定","[]","[]",0,1,0,8),
            ]
            for _rid,_label,_desc,_caps,_pages,_appr,_xfer,_sys,_order in _repair:
                db.execute(
                    "INSERT OR IGNORE INTO roles(id,label,description,capabilities,admin_pages,"
                    "can_approve,can_transfer,is_system,enabled,sort_order,created_at,updated_at) "
                    "VALUES(?,?,?,?,?,?,?,?,1,?,?,?)",
                    (_rid,_label,_desc,_caps,_pages,_appr,_xfer,_sys,_order,_now2,_now2))

            # 迁移 custom_roles → roles
            for _cr in db.execute("SELECT * FROM custom_roles").fetchall():
                _cols = [d[0] for d in db.execute("SELECT * FROM roles LIMIT 0").description]
                if _cr["id"] not in [r[0] for r in db.execute("SELECT id FROM roles").fetchall()]:
                    db.execute("INSERT INTO roles(id,label,description,capabilities,admin_pages,can_approve,can_transfer,is_system,enabled,sort_order,created_at,updated_at) VALUES(?,?,?,?,?,?,?,0,?,99,?,?)",
                        (_cr["id"],_cr["label"],_cr["description"],_cr["capabilities"],_cr["admin_pages"],
                         _cr["can_approve"],_cr["can_transfer"],_cr["enabled"],_cr["created_at"],_cr["updated_at"]))
            db.execute("DROP TABLE IF EXISTS custom_roles")

            if audit_chain_is_new:
                previous = ""
                for row in db.execute("SELECT * FROM audit_events ORDER BY id"):
                    event = dict(row); digest = self._audit_digest(event, previous)
                    db.execute("INSERT INTO audit_chain(event_id,prev_hash,event_hash) VALUES(?,?,?)",
                               (event["id"], previous, digest))
                    previous = digest
            self._verify_audit_chain(db)
            db.execute(
                "INSERT INTO schema_metadata(id,version,updated_at) VALUES(1,?,?) "
                "ON CONFLICT(id) DO UPDATE SET version=excluded.version,updated_at=excluded.updated_at",
                (self.SCHEMA_VERSION, int(time.time())),
            )
            # F9：管理员初始化标记。首次启动 admin_initialized=0，必须通过 CLI 设置密码后才能登录。
            if not self._column_exists(db, "system_config", "admin_initialized"):
                db.execute("ALTER TABLE system_config ADD COLUMN admin_initialized INTEGER NOT NULL DEFAULT 0")
        if retired_ldap_sync:
            # 迁移清除了 LDAP 同步的残留数据（可能含旧凭据）：留审计，只记数量。
            self.audit(request_id=f"ldap-sync-retired-{int(time.time())}", actor="system",
                       action="ldap_sync.retired", object_id=None, outcome="success",
                       source_zone="admin", remote_addr="local", details=retired_ldap_sync)

    @staticmethod
    def _column_exists(db, table: str, column: str) -> bool:
        return column in {row[1] for row in db.execute(f"PRAGMA table_info({table})").fetchall()}

    @staticmethod
    def _audit_digest(event: Dict[str, Any], previous: str) -> str:
        fields = ("id", "timestamp", "request_id", "actor", "action", "object_id",
                  "outcome", "source_zone", "remote_addr", "details")
        canonical = json.dumps([event.get(key) for key in fields], ensure_ascii=False,
                               separators=(",", ":"))
        return hashlib.sha256((previous + "\n" + canonical).encode("utf-8")).hexdigest()

    def _verify_audit_chain(self, db) -> Dict[str, Any]:
        # Both reads must observe one snapshot: an event committed between
        # the row scan and the COUNT(*) would otherwise look like a chain
        # mismatch ("record count mismatch") on a healthy database. Callers
        # that already hold a transaction (schema initialization) keep it.
        started = not db.in_transaction
        if started: db.execute("BEGIN")
        try:
            rows = db.execute(
                "SELECT e.*,c.prev_hash,c.event_hash FROM audit_events e "
                "LEFT JOIN audit_chain c ON c.event_id=e.id ORDER BY e.id"
            ).fetchall()
            chain_count = db.execute("SELECT COUNT(*) FROM audit_chain").fetchone()[0]
        finally:
            if started: db.execute("COMMIT")
        previous = ""; count = 0
        if chain_count != len(rows): raise RuntimeError("audit chain record count mismatch")
        for raw in rows:
            row = dict(raw); stored_previous = row.pop("prev_hash"); stored_hash = row.pop("event_hash")
            expected = self._audit_digest(row, previous)
            if stored_previous != previous or stored_hash != expected:
                raise RuntimeError(f"audit chain verification failed at event {row['id']}")
            previous = expected; count += 1
        return {"events": count, "head": previous}

    def verify_audit_chain(self) -> Dict[str, Any]:
        with self.connect() as db: return self._verify_audit_chain(db)

    def schema_version(self) -> int:
        row = self.one("SELECT version FROM schema_metadata WHERE id=1")
        return int(row["version"]) if row else 0

    def is_admin_initialized(self) -> bool:
        """F9：管理员密码是否已设置。未初始化前禁止管理员登录。"""
        return self.get_config("admin_initialized", "0") == "1"

    def mark_admin_initialized(self) -> None:
        self.set_config("admin_initialized", "1", "system")

    def admin_password_set(self) -> bool:
        """管理员在 local_accounts 中是否有密码。"""
        with self.connect() as db:
            row = db.execute("SELECT COUNT(*) FROM local_accounts a "
                             "JOIN users u ON u.username=a.username "
                             "WHERE u.global_admin=1 AND a.enabled=1").fetchone()
            return bool(row and row[0])

    def execute(self, sql: str, args=()) -> int:
        with self._lock, self.connect() as db:
            cursor = db.execute(sql, args)
            return cursor.rowcount

    def transaction(self, statements, *, required_rows=None) -> List[int]:
        with self._lock, self.connect() as db:
            counts = [db.execute(sql, args).rowcount for sql, args in statements]
            for index, expected in (required_rows or {}).items():
                if counts[index] != expected:
                    raise MutationConflictError(
                        "security state mutation affected an unexpected number of rows")
            return counts

    def transaction_audited(self, statements, *, audit: Dict[str, Any], required_rows=None) -> List[int]:
        with self._lock, self.connect() as db:
            counts = [db.execute(sql, args).rowcount for sql, args in statements]
            for index, expected in (required_rows or {}).items():
                if counts[index] != expected:
                    raise MutationConflictError(
                        "security state mutation affected an unexpected number of rows")
            self._append_audit(db, **audit)
            return counts

    def execute_audited_counted(self, sql: str, args, *, audit_factory) -> int:
        """Audit an aggregate maintenance mutation with its committed row count.

        Zero-row housekeeping is intentionally silent. The factory is invoked
        inside the write transaction so event details cannot race the mutation.
        """
        with self._lock, self.connect() as db:
            count = db.execute(sql, args).rowcount
            if count:
                self._append_audit(db, **audit_factory(count))
            return count

    def one(self, sql: str, args=()) -> Optional[Dict[str, Any]]:
        with self.connect() as db:
            row = db.execute(sql, args).fetchone()
            return dict(row) if row else None

    def all(self, sql: str, args=()) -> List[Dict[str, Any]]:
        with self.connect() as db:
            return [dict(row) for row in db.execute(sql, args).fetchall()]

    def ensure_user(self, username: str, global_admin: bool = False, role: Optional[str] = None):
        self.execute(
            "INSERT INTO users(username,global_admin,principal_type,enabled,role) VALUES(?,?,'human',1,?) "
            "ON CONFLICT(username) DO UPDATE SET global_admin=MAX(global_admin,excluded.global_admin)",
            (username, int(global_admin), role or "user"),
        )

    def is_global_admin(self, username: str) -> bool:
        row = self.one("SELECT global_admin,enabled,principal_type FROM users WHERE username=?", (username,))
        return bool(row and row["global_admin"] and row["enabled"] and row["principal_type"] == "human")

    def is_approver(self, username: str) -> bool:
        row = self.one("SELECT approver,enabled,principal_type FROM users WHERE username=?", (username,))
        return bool(row and row["approver"] and row["enabled"] and row["principal_type"] == "human")

    def audit(self, *, request_id: str, actor: str, action: str,
              object_id: Optional[str], outcome: str, source_zone: str, remote_addr: str,
              details: Dict[str, Any]):
        with self._lock, self.connect() as db:
            self._append_audit(db, request_id=request_id, actor=actor, action=action,
                               object_id=object_id, outcome=outcome,
                               source_zone=source_zone, remote_addr=remote_addr, details=details)

    def _append_audit(self, db, *, request_id: str, actor: str, action: str,
                      object_id: Optional[str], outcome: str,
                      source_zone: str, remote_addr: str, details: Dict[str, Any]):
        values = (int(time.time()), request_id, actor, action, object_id, outcome,
                  source_zone, remote_addr, json.dumps(details, ensure_ascii=False, sort_keys=True))
        cursor = db.execute(
            "INSERT INTO audit_events(timestamp,request_id,actor,action,object_id,outcome,source_zone,remote_addr,details) "
            "VALUES(?,?,?,?,?,?,?,?,?)", values,
        )
        event_id = cursor.lastrowid
        previous_row = db.execute("SELECT event_hash FROM audit_chain ORDER BY event_id DESC LIMIT 1").fetchone()
        previous = previous_row[0] if previous_row else ""
        event = dict(db.execute("SELECT * FROM audit_events WHERE id=?", (event_id,)).fetchone())
        digest = self._audit_digest(event, previous)
        db.execute("INSERT INTO audit_chain(event_id,prev_hash,event_hash) VALUES(?,?,?)",
                   (event_id, previous, digest))

    def execute_audited(self, sql: str, args, *, error: str, audit: Dict[str, Any]) -> int:
        """Commit one security-state mutation and its chained event atomically."""
        with self._lock, self.connect() as db:
            cursor = db.execute(sql, args)
            if cursor.rowcount != 1: raise RuntimeError(error)
            self._append_audit(db, **audit)
            return cursor.rowcount

    def get_config(self, key: str, default: str) -> str:
        row = self.one("SELECT value FROM system_config WHERE key=?", (key,))
        return row["value"] if row else default

    @staticmethod
    def config_statements(items, actor: str):
        """一组 system_config 写入的语句（与 set_config 同一条 UPSERT），给调用方放进它自己的带审计事务里。"""
        now = int(time.time())
        return [("INSERT INTO system_config(key,value,updated_at,updated_by) VALUES(?,?,?,?) "
                 "ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at,updated_by=excluded.updated_by",
                 (key, value, now, actor)) for key, value in items]

    def set_config(self, key: str, value: str, actor: str):
        self.execute(*self.config_statements([(key, value)], actor)[0])
