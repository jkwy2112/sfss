-- Scoped V2 service tokens for non-interactive automation (sfss-agent style).
-- Depends only on 001_multi_zone: tokens bind a service principal and a zone;
-- channel/action scope is NOT stored on the token — it is read live from
-- channel_grant at every authentication, so revoking a grant immediately
-- narrows the token. Production installation order is 001 -> 002 -> 003 ->
-- 004 -> 005; isolated tests may use 001 -> 005.
BEGIN;

DO $migration$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM sfss_v2.schema_migration WHERE version = '001_multi_zone') THEN
        RAISE EXCEPTION 'migration 005_service_tokens requires 001_multi_zone';
    END IF;
    IF EXISTS (SELECT 1 FROM sfss_v2.schema_migration WHERE version = '005_service_tokens') THEN
        RAISE EXCEPTION 'migration 005_service_tokens has already been applied';
    END IF;
END;
$migration$;

CREATE TABLE sfss_v2.service_token (
    id text PRIMARY KEY,
    principal_id text NOT NULL REFERENCES sfss_v2.principal(id) ON DELETE RESTRICT,
    zone_id text NOT NULL REFERENCES sfss_v2.zone(id) ON DELETE RESTRICT,
    label text NOT NULL CHECK (length(btrim(label)) BETWEEN 1 AND 128),
    token_hash text NOT NULL UNIQUE CHECK (token_hash ~ '^[0-9a-f]{64}$'),
    issued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    last_used_at timestamptz,
    revoked_at timestamptz,
    created_by_principal_id text REFERENCES sfss_v2.principal(id) ON DELETE SET NULL,
    -- 主体必须是 kind='service'：PostgreSQL CHECK 不支持子查询，
    -- 由仓储层（pg_service_tokens.issue）强制并由专项测试覆盖。
    CONSTRAINT service_token_expires_after_issue CHECK (expires_at > issued_at)
);

CREATE INDEX service_token_active_lookup
    ON sfss_v2.service_token(token_hash, expires_at)
    WHERE revoked_at IS NULL;

INSERT INTO sfss_v2.schema_migration(version) VALUES ('005_service_tokens');
COMMIT;
