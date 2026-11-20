-- Human sessions depend only on 001_multi_zone (not on transfer migration 002).
-- Production installation order is 001 -> 002 -> 003; isolated tests may use 001 -> 003.
BEGIN;

DO $migration$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM sfss_v2.schema_migration WHERE version = '001_multi_zone') THEN
        RAISE EXCEPTION 'migration 003_zone_sessions requires 001_multi_zone';
    END IF;
    IF EXISTS (SELECT 1 FROM sfss_v2.schema_migration WHERE version = '003_zone_sessions') THEN
        RAISE EXCEPTION 'migration 003_zone_sessions has already been applied';
    END IF;
END;
$migration$;

CREATE TABLE sfss_v2.human_session (
    token_hash text PRIMARY KEY CHECK (token_hash ~ '^[0-9a-f]{64}$'),
    principal_id text NOT NULL REFERENCES sfss_v2.principal(id) ON DELETE RESTRICT,
    zone_id text NOT NULL REFERENCES sfss_v2.zone(id) ON DELETE RESTRICT,
    auth_backend text NOT NULL CHECK (length(btrim(auth_backend)) > 0),
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL,
    idle_seconds integer NOT NULL CHECK (idle_seconds > 0),
    revoked_at timestamptz,
    CHECK (expires_at > issued_at),
    CHECK (last_seen_at >= issued_at AND last_seen_at < expires_at),
    CHECK (revoked_at IS NULL OR revoked_at >= issued_at)
);

CREATE INDEX human_session_user_active
    ON sfss_v2.human_session(principal_id, issued_at, token_hash)
    WHERE revoked_at IS NULL;

INSERT INTO sfss_v2.schema_migration(version) VALUES ('003_zone_sessions');
COMMIT;
