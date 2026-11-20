-- New PostgreSQL platform only; 001/002 do not migrate historical SQLite data.
BEGIN;
DO $migration$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM sfss_v2.schema_migration WHERE version = '001_multi_zone') THEN
        RAISE EXCEPTION 'migration 001_multi_zone is required';
    END IF;
    IF EXISTS (SELECT 1 FROM sfss_v2.schema_migration WHERE version = '002_transfer_creation') THEN
        RAISE EXCEPTION 'migration 002_transfer_creation has already been applied';
    END IF;
END;
$migration$;

-- Existing platform rows may have NULL metadata; new repository writes supply all fields.
ALTER TABLE sfss_v2.transfer
    ADD COLUMN filename text CHECK (filename IS NULL OR char_length(filename) BETWEEN 1 AND 255),
    ADD COLUMN size_bytes bigint CHECK (size_bytes IS NULL OR size_bytes > 0),
    ADD COLUMN purpose text CHECK (purpose IS NULL OR char_length(purpose) BETWEEN 1 AND 1000);

CREATE TABLE sfss_v2.transfer_creation_key (
    owner_id text NOT NULL,
    source_zone_id text NOT NULL,
    operation text NOT NULL CHECK (operation = 'create_transfer'),
    key text NOT NULL CHECK (char_length(key) BETWEEN 1 AND 200),
    request_sha256 text NOT NULL CHECK (request_sha256 ~ '^[0-9a-f]{64}$'),
    transfer_id text NOT NULL UNIQUE,
    upload_id text NOT NULL UNIQUE,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (owner_id, source_zone_id, operation, key),
    FOREIGN KEY (transfer_id, owner_id, source_zone_id)
        REFERENCES sfss_v2.transfer(id, owner_id, source_zone_id) ON DELETE RESTRICT,
    FOREIGN KEY (upload_id, transfer_id)
        REFERENCES sfss_v2.upload_session(id, transfer_id) ON DELETE RESTRICT
);
INSERT INTO sfss_v2.schema_migration(version) VALUES ('002_transfer_creation');
COMMIT;
