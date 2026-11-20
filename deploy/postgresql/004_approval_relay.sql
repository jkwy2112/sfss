-- V2 relay provenance. Apply after 001/002; independent of human sessions 003.
BEGIN;
DO $migration$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM sfss_v2.schema_migration WHERE version='002_transfer_creation') THEN
        RAISE EXCEPTION '004_approval_relay requires 002_transfer_creation';
    END IF;
    IF EXISTS (SELECT 1 FROM sfss_v2.schema_migration WHERE version='004_approval_relay') THEN
        RAISE EXCEPTION '004_approval_relay already applied';
    END IF;
END; $migration$;
CREATE TABLE sfss_v2.approval_request (
    id text PRIMARY KEY,
    relay_id text NOT NULL,
    external_id text NOT NULL,
    transfer_id text NOT NULL UNIQUE,
    artifact_id text NOT NULL REFERENCES sfss_v2.artifact(id) ON DELETE RESTRICT,
    sha256 char(64) NOT NULL,
    source_zone_id text NOT NULL,
    destination_zone_id text NOT NULL,
    policy_id text NOT NULL,
    expected_revision bigint NOT NULL CHECK(expected_revision>0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE(relay_id,external_id),
    FOREIGN KEY(transfer_id,sha256,destination_zone_id,policy_id)
        REFERENCES sfss_v2.transfer(id,sha256,destination_zone_id,policy_id) ON DELETE RESTRICT
);
CREATE TABLE sfss_v2.approval_receipt (
    id text PRIMARY KEY,
    request_id text NOT NULL UNIQUE REFERENCES sfss_v2.approval_request(id) ON DELETE RESTRICT,
    relay_id text NOT NULL,
    event_id text NOT NULL,
    payload_hash char(64) NOT NULL CHECK(payload_hash ~ '^[0-9a-f]{64}$'),
    approval_id text NOT NULL UNIQUE REFERENCES sfss_v2.approval(id) ON DELETE RESTRICT,
    approver_subject text NOT NULL,
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE(relay_id,event_id)
);
CREATE TABLE sfss_v2.approval_nonce (
    relay_id text NOT NULL,
    nonce text NOT NULL,
    payload_hash char(64) NOT NULL CHECK(payload_hash ~ '^[0-9a-f]{64}$'),
    receipt_id text NOT NULL REFERENCES sfss_v2.approval_receipt(id) ON DELETE RESTRICT,
    PRIMARY KEY(relay_id,nonce)
);
CREATE FUNCTION sfss_v2.protect_approval_provenance() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'approval provenance is immutable'; END; $$;
CREATE TRIGGER approval_request_immutable BEFORE UPDATE OR DELETE ON sfss_v2.approval_request
    FOR EACH ROW EXECUTE FUNCTION sfss_v2.protect_approval_provenance();
CREATE TRIGGER approval_receipt_immutable BEFORE UPDATE OR DELETE ON sfss_v2.approval_receipt
    FOR EACH ROW EXECUTE FUNCTION sfss_v2.protect_approval_provenance();
CREATE TRIGGER approval_nonce_immutable BEFORE UPDATE OR DELETE ON sfss_v2.approval_nonce
    FOR EACH ROW EXECUTE FUNCTION sfss_v2.protect_approval_provenance();
CREATE TRIGGER approval_decision_immutable BEFORE UPDATE OR DELETE ON sfss_v2.approval
    FOR EACH ROW EXECUTE FUNCTION sfss_v2.protect_approval_provenance();
REVOKE ALL ON sfss_v2.approval_request,sfss_v2.approval_receipt,sfss_v2.approval_nonce FROM PUBLIC;
-- Deployment must grant INSERT only to the trusted approval runtime; ordinary
-- upload/release/download roles receive SELECT, never provenance INSERT/UPDATE.
INSERT INTO sfss_v2.schema_migration(version) VALUES('004_approval_relay');
COMMIT;
