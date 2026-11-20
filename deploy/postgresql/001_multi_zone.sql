-- SFSS v2 initial schema. This is intentionally separate from the v1 SQLite store.
-- Apply only to a new, explicitly selected PostgreSQL database after review.
BEGIN;

CREATE SCHEMA IF NOT EXISTS sfss_v2;

CREATE TABLE IF NOT EXISTS sfss_v2.schema_migration (
    version text PRIMARY KEY,
    applied_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- Deliberately not idempotent: the migration ledger rejects a second application.
DO $migration$
BEGIN
    IF EXISTS (SELECT 1 FROM sfss_v2.schema_migration WHERE version = '001_multi_zone') THEN
        RAISE EXCEPTION 'migration 001_multi_zone has already been applied';
    END IF;
END;
$migration$;

CREATE TABLE sfss_v2.zone (
    id text PRIMARY KEY,
    name text NOT NULL,
    enabled boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE sfss_v2.gateway (
    id text PRIMARY KEY,
    zone_id text NOT NULL REFERENCES sfss_v2.zone(id) ON DELETE RESTRICT,
    certificate_identity text NOT NULL UNIQUE,
    enabled boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE sfss_v2.channel (
    id text PRIMARY KEY,
    source_zone_id text NOT NULL REFERENCES sfss_v2.zone(id) ON DELETE RESTRICT,
    destination_zone_id text NOT NULL REFERENCES sfss_v2.zone(id) ON DELETE RESTRICT,
    active_policy_id text NOT NULL,
    enabled boolean NOT NULL DEFAULT true,
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT channel_distinct_zones CHECK (source_zone_id <> destination_zone_id),
    CONSTRAINT channel_zone_pair_unique UNIQUE (source_zone_id, destination_zone_id),
    CONSTRAINT channel_id_active_policy_unique UNIQUE (id, active_policy_id),
    CONSTRAINT channel_id_zones_unique UNIQUE (id, source_zone_id, destination_zone_id)
);

CREATE TABLE sfss_v2.policy_version (
    id text PRIMARY KEY,
    channel_id text NOT NULL REFERENCES sfss_v2.channel(id) ON DELETE RESTRICT,
    version integer NOT NULL CHECK (version > 0),
    restrictions jsonb NOT NULL DEFAULT '{}'::jsonb,
    required_scanners text[] NOT NULL CHECK (cardinality(required_scanners) > 0
        AND array_position(required_scanners, NULL) IS NULL
        AND array_position(required_scanners, '') IS NULL),
    approval_required boolean NOT NULL DEFAULT false,
    ttl_seconds integer NOT NULL CHECK (ttl_seconds > 0),
    published_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT policy_version_channel_unique UNIQUE (channel_id, version),
    CONSTRAINT policy_id_channel_unique UNIQUE (id, channel_id),
    CONSTRAINT policy_channel_id_unique UNIQUE (channel_id, id)
);

-- Added after both tables exist to avoid the channel/policy creation cycle.
ALTER TABLE sfss_v2.channel
    ADD CONSTRAINT channel_active_policy_fk
    FOREIGN KEY (id, active_policy_id)
    REFERENCES sfss_v2.policy_version(channel_id, id)
    DEFERRABLE INITIALLY DEFERRED;

CREATE TABLE sfss_v2.principal (
    id text PRIMARY KEY,
    kind text NOT NULL CHECK (kind IN ('human', 'service')),
    external_subject text,
    display_name text NOT NULL,
    enabled boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (kind, external_subject)
);

CREATE TABLE sfss_v2.channel_grant (
    principal_id text NOT NULL REFERENCES sfss_v2.principal(id) ON DELETE RESTRICT,
    channel_id text NOT NULL REFERENCES sfss_v2.channel(id) ON DELETE RESTRICT,
    action text NOT NULL CHECK (action IN ('send', 'receive', 'approve', 'manage')),
    granted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (principal_id, channel_id, action)
);

CREATE TABLE sfss_v2.transfer (
    id text PRIMARY KEY,
    owner_id text NOT NULL REFERENCES sfss_v2.principal(id) ON DELETE RESTRICT,
    channel_id text NOT NULL,
    source_zone_id text NOT NULL,
    destination_zone_id text NOT NULL,
    policy_id text NOT NULL,
    state text NOT NULL CHECK (state IN ('uploading', 'pending_scan', 'scanning', 'pending_approval', 'pending_release', 'quarantined', 'rejected', 'released', 'expired', 'cancelled')),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    sha256 char(64) CHECK (sha256 IS NULL OR sha256 ~ '^[0-9a-f]{64}$'),
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT transfer_channel_zones_fk FOREIGN KEY (channel_id, source_zone_id, destination_zone_id)
        REFERENCES sfss_v2.channel(id, source_zone_id, destination_zone_id) ON DELETE RESTRICT,
    CONSTRAINT transfer_policy_channel_fk FOREIGN KEY (policy_id, channel_id)
        REFERENCES sfss_v2.policy_version(id, channel_id) ON DELETE RESTRICT,
    CONSTRAINT transfer_id_channel_unique UNIQUE (id, channel_id),
    CONSTRAINT transfer_owner_zone_unique UNIQUE (id, owner_id, source_zone_id),
    CONSTRAINT transfer_zone_policy_unique UNIQUE (id, destination_zone_id, policy_id),
    CONSTRAINT transfer_digest_unique UNIQUE (id, sha256),
    CONSTRAINT transfer_approval_binding_unique UNIQUE (id, sha256, destination_zone_id, policy_id),
    CONSTRAINT transfer_policy_binding_unique UNIQUE (id, policy_id),
    CHECK (expires_at > created_at),
    CHECK (state IN ('uploading', 'cancelled', 'expired') OR sha256 IS NOT NULL)
);

CREATE TABLE sfss_v2.artifact (
    id text PRIMARY KEY,
    transfer_id text NOT NULL UNIQUE REFERENCES sfss_v2.transfer(id) ON DELETE RESTRICT,
    sha256 char(64) NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    size_bytes bigint NOT NULL CHECK (size_bytes > 0),
    isolation_ref text NOT NULL UNIQUE,
    released_ref text UNIQUE,
    sealed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (id, transfer_id, sha256),
    FOREIGN KEY (transfer_id, sha256) REFERENCES sfss_v2.transfer(id, sha256) ON DELETE RESTRICT
);

CREATE TABLE sfss_v2.upload_session (
    id text PRIMARY KEY,
    transfer_id text NOT NULL,
    owner_id text NOT NULL,
    source_zone_id text NOT NULL,
    state text NOT NULL CHECK (state IN ('uploading', 'completed', 'cancelled', 'expired')),
    total_size bigint NOT NULL CHECK (total_size > 0),
    part_size bigint NOT NULL CHECK (part_size > 0),
    part_count integer NOT NULL CHECK (part_count > 0),
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (transfer_id, owner_id, source_zone_id)
        REFERENCES sfss_v2.transfer(id, owner_id, source_zone_id) ON DELETE RESTRICT,
    UNIQUE (id, transfer_id),
    CHECK (expires_at > created_at),
    CHECK (part_count = (total_size - 1) / part_size + 1)
);

CREATE TABLE sfss_v2.upload_part (
    upload_id text NOT NULL REFERENCES sfss_v2.upload_session(id) ON DELETE RESTRICT,
    part_number integer NOT NULL CHECK (part_number > 0),
    size_bytes bigint NOT NULL CHECK (size_bytes > 0),
    sha256 char(64) NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    storage_ref text NOT NULL UNIQUE,
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (upload_id, part_number)
);

CREATE TABLE sfss_v2.scan_evidence (
    id text PRIMARY KEY,
    transfer_id text NOT NULL REFERENCES sfss_v2.transfer(id) ON DELETE RESTRICT,
    artifact_id text NOT NULL REFERENCES sfss_v2.artifact(id) ON DELETE RESTRICT,
    sha256 char(64) NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    scanner text NOT NULL,
    policy_id text NOT NULL,
    rule_version text NOT NULL,
    outcome text NOT NULL CHECK (outcome IN ('passed', 'failed', 'error', 'unknown')),
    integrity_verified boolean NOT NULL DEFAULT false,
    scanned_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (artifact_id, scanner, rule_version, policy_id),
    FOREIGN KEY (artifact_id, transfer_id, sha256)
        REFERENCES sfss_v2.artifact(id, transfer_id, sha256) ON DELETE RESTRICT,
    FOREIGN KEY (transfer_id, policy_id)
        REFERENCES sfss_v2.transfer(id, policy_id) ON DELETE RESTRICT
);

CREATE TABLE sfss_v2.approval (
    id text PRIMARY KEY,
    transfer_id text NOT NULL,
    sha256 char(64) NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    destination_zone_id text NOT NULL,
    policy_id text NOT NULL,
    approver_id text NOT NULL REFERENCES sfss_v2.principal(id) ON DELETE RESTRICT,
    decision text NOT NULL CHECK (decision IN ('approved', 'rejected')),
    revision bigint NOT NULL CHECK (revision > 0),
    comment text NOT NULL DEFAULT '',
    decided_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (transfer_id, sha256, destination_zone_id, policy_id)
        REFERENCES sfss_v2.transfer(id, sha256, destination_zone_id, policy_id) ON DELETE RESTRICT,
    UNIQUE (transfer_id, revision)
);

CREATE TABLE sfss_v2.job (
    id text PRIMARY KEY,
    transfer_id text NOT NULL REFERENCES sfss_v2.transfer(id) ON DELETE RESTRICT,
    kind text NOT NULL CHECK (kind IN ('scan', 'approval', 'release', 'cleanup')),
    idempotency_key text NOT NULL UNIQUE,
    state text NOT NULL CHECK (state IN ('pending', 'running', 'succeeded', 'failed', 'cancelled')),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    max_attempts integer NOT NULL CHECK (max_attempts > 0),
    available_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    lease_until timestamptz,
    lease_owner text,
    generation bigint NOT NULL DEFAULT 0 CHECK (generation >= 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK ((state = 'running' AND lease_owner IS NOT NULL AND lease_until IS NOT NULL AND generation > 0)
        OR (state <> 'running' AND lease_owner IS NULL AND lease_until IS NULL))
);

CREATE TABLE sfss_v2.outbox (
    id text PRIMARY KEY,
    job_id text NOT NULL UNIQUE REFERENCES sfss_v2.job(id) ON DELETE RESTRICT,
    event_type text NOT NULL,
    payload jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    published_at timestamptz
);

CREATE TABLE sfss_v2.audit_event (
    id text PRIMARY KEY,
    request_id text NOT NULL,
    actor_id text REFERENCES sfss_v2.principal(id) ON DELETE RESTRICT,
    gateway_id text REFERENCES sfss_v2.gateway(id) ON DELETE RESTRICT,
    zone_id text REFERENCES sfss_v2.zone(id) ON DELETE RESTRICT,
    transfer_id text REFERENCES sfss_v2.transfer(id) ON DELETE RESTRICT,
    action text NOT NULL,
    result text NOT NULL,
    details jsonb NOT NULL DEFAULT '{}'::jsonb,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE FUNCTION sfss_v2.reject_published_policy_change() RETURNS trigger
LANGUAGE plpgsql AS $function$
BEGIN
    RAISE EXCEPTION 'published policy versions are immutable';
END;
$function$;

CREATE TRIGGER policy_version_immutable
    BEFORE UPDATE OR DELETE ON sfss_v2.policy_version
    FOR EACH ROW EXECUTE FUNCTION sfss_v2.reject_published_policy_change();

CREATE FUNCTION sfss_v2.protect_transfer_binding() RETURNS trigger
LANGUAGE plpgsql AS $function$
BEGIN
    IF (NEW.id, NEW.owner_id, NEW.channel_id, NEW.source_zone_id, NEW.destination_zone_id, NEW.policy_id)
        IS DISTINCT FROM
       (OLD.id, OLD.owner_id, OLD.channel_id, OLD.source_zone_id, OLD.destination_zone_id, OLD.policy_id)
       OR (OLD.sha256 IS NOT NULL AND NEW.sha256 IS DISTINCT FROM OLD.sha256) THEN
        RAISE EXCEPTION 'transfer identity, route, policy and sealed digest are immutable';
    END IF;
    RETURN NEW;
END;
$function$;

CREATE TRIGGER transfer_binding_immutable BEFORE UPDATE ON sfss_v2.transfer
    FOR EACH ROW EXECUTE FUNCTION sfss_v2.protect_transfer_binding();

CREATE INDEX transfer_sent_page ON sfss_v2.transfer(owner_id, source_zone_id, created_at DESC, id DESC);
CREATE INDEX transfer_received_page ON sfss_v2.transfer(owner_id, destination_zone_id, created_at DESC, id DESC)
    WHERE state = 'released';
CREATE INDEX job_available ON sfss_v2.job(available_at, id) WHERE state = 'pending';
CREATE INDEX job_expired_lease ON sfss_v2.job(lease_until, id) WHERE state = 'running';
CREATE INDEX outbox_unpublished ON sfss_v2.outbox(created_at, id) WHERE published_at IS NULL;

INSERT INTO sfss_v2.schema_migration(version) VALUES ('001_multi_zone');
COMMIT;
