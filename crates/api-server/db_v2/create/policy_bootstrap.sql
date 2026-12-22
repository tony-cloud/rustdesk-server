CREATE INDEX IF NOT EXISTS policy_peer_uuid ON peer(uuid);

CREATE TABLE IF NOT EXISTS policy_bootstrap (
    request_id TEXT NOT NULL UNIQUE,
    device_guid TEXT NOT NULL,
    peer_guid BLOB NOT NULL REFERENCES peer(guid) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL,
    platform TEXT NOT NULL CHECK(platform IN ('windows', 'macos', 'linux')),
    public_key BLOB NOT NULL CHECK(length(public_key) = 32),
    authority TEXT NOT NULL,
    signer_sha256 TEXT NOT NULL,
    approved INTEGER NOT NULL DEFAULT 0 CHECK(approved IN (0, 1)),
    expires_at INTEGER NOT NULL,
    enrollment_id TEXT REFERENCES policy_enrollment(id) ON DELETE CASCADE,
    PRIMARY KEY (device_guid, fingerprint, platform)
) WITHOUT ROWID;
CREATE UNIQUE INDEX IF NOT EXISTS policy_bootstrap_approved ON policy_bootstrap(device_guid) WHERE approved = 1;
CREATE INDEX IF NOT EXISTS policy_bootstrap_expiry ON policy_bootstrap(expires_at) WHERE enrollment_id IS NULL;
CREATE INDEX IF NOT EXISTS policy_bootstrap_peer ON policy_bootstrap(peer_guid);

-- An old approval must not revive if a peer or its tenant is later restored.
CREATE TRIGGER IF NOT EXISTS invalidate_bootstrap_peer
AFTER UPDATE OF guid, id, uuid, pk, status, team_guid ON peer
WHEN NEW.guid IS NOT OLD.guid OR NEW.id IS NOT OLD.id OR NEW.uuid IS NOT OLD.uuid
  OR NEW.pk IS NOT OLD.pk OR NEW.status IS NOT OLD.status OR NEW.team_guid IS NOT OLD.team_guid
BEGIN
    DELETE FROM policy_bootstrap WHERE peer_guid = OLD.guid;
END;

-- Some connections run the baseline schema with foreign keys disabled.
CREATE TRIGGER IF NOT EXISTS invalidate_bootstrap_peer_delete
AFTER DELETE ON peer
BEGIN
    DELETE FROM policy_bootstrap WHERE peer_guid = OLD.guid;
END;

-- The rollback release issues manual tickets by upsert. BEFORE INSERT covers renewals too.
CREATE TRIGGER IF NOT EXISTS invalidate_bootstrap_ticket
BEFORE INSERT ON policy_ticket
BEGIN
    DELETE FROM policy_bootstrap WHERE device_guid = NEW.device_guid;
END;

CREATE TRIGGER IF NOT EXISTS invalidate_bootstrap_policy_team
AFTER UPDATE OF team_guid ON policy_device
WHEN NEW.team_guid IS NOT OLD.team_guid
BEGIN
    DELETE FROM policy_bootstrap WHERE device_guid = OLD.guid;
END;

-- A successful sync proves receipt even if the original enrollment response was lost.
CREATE TRIGGER IF NOT EXISTS finish_bootstrap
AFTER UPDATE OF applied_revision, revoked_revision ON policy_enrollment
WHEN NEW.applied_revision IS NOT NULL OR NEW.revoked_revision IS NOT NULL
BEGIN
    DELETE FROM policy_bootstrap WHERE device_guid = OLD.device_guid AND enrollment_id = OLD.id;
END;

-- A signed policy key does not identify one of several host registrations.
-- Keep the unbound request as evidence of explicit selection until recovery ends.
CREATE TABLE IF NOT EXISTS policy_bootstrap_candidate (
    request_id TEXT NOT NULL UNIQUE,
    device_guid TEXT NOT NULL,
    uuid BLOB NOT NULL,
    fingerprint TEXT NOT NULL,
    platform TEXT NOT NULL CHECK(platform IN ('windows', 'macos', 'linux')),
    public_key BLOB NOT NULL CHECK(length(public_key) = 32),
    authority TEXT NOT NULL,
    signer_sha256 TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (device_guid, fingerprint, platform)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS policy_candidate_uuid ON policy_bootstrap_candidate(uuid);
CREATE INDEX IF NOT EXISTS policy_candidate_expiry ON policy_bootstrap_candidate(expires_at);

-- Also covers cancellation, first applied sync and revocation by older servers.
CREATE TRIGGER IF NOT EXISTS finish_bootstrap_candidate
AFTER DELETE ON policy_bootstrap
BEGIN
    DELETE FROM policy_bootstrap_candidate WHERE request_id = OLD.request_id;
END;

-- A change to any sibling invalidates the choice, including a singleton approval
-- made before the second registration appeared. Do not rely on foreign keys.
CREATE TRIGGER IF NOT EXISTS invalidate_bootstrap_set_insert
AFTER INSERT ON peer
BEGIN
    DELETE FROM policy_bootstrap WHERE peer_guid IN (SELECT guid FROM peer WHERE uuid = NEW.uuid);
    DELETE FROM policy_bootstrap_candidate WHERE uuid = NEW.uuid;
END;

CREATE TRIGGER IF NOT EXISTS invalidate_bootstrap_set_update
BEFORE UPDATE OF guid, id, uuid, pk, status, team_guid ON peer
WHEN NEW.guid IS NOT OLD.guid OR NEW.id IS NOT OLD.id OR NEW.uuid IS NOT OLD.uuid
  OR NEW.pk IS NOT OLD.pk OR NEW.status IS NOT OLD.status OR NEW.team_guid IS NOT OLD.team_guid
BEGIN
    DELETE FROM policy_bootstrap WHERE peer_guid IN (SELECT guid FROM peer WHERE uuid IN (OLD.uuid, NEW.uuid));
    DELETE FROM policy_bootstrap_candidate WHERE uuid IN (OLD.uuid, NEW.uuid);
END;

CREATE TRIGGER IF NOT EXISTS invalidate_bootstrap_set_delete
BEFORE DELETE ON peer
BEGIN
    DELETE FROM policy_bootstrap WHERE peer_guid IN (SELECT guid FROM peer WHERE uuid = OLD.uuid);
    DELETE FROM policy_bootstrap_candidate WHERE uuid = OLD.uuid;
END;

CREATE TRIGGER IF NOT EXISTS invalidate_candidate_ticket
BEFORE INSERT ON policy_ticket
BEGIN
    DELETE FROM policy_bootstrap_candidate WHERE device_guid = NEW.device_guid;
END;

CREATE TRIGGER IF NOT EXISTS invalidate_bootstrap_ticket_renewal
AFTER UPDATE OF expires_at, token_hash, device_guid ON policy_ticket
WHEN NEW.expires_at > OLD.expires_at OR NEW.token_hash IS NOT OLD.token_hash OR NEW.device_guid IS NOT OLD.device_guid
BEGIN
    DELETE FROM policy_bootstrap WHERE device_guid = NEW.device_guid;
    DELETE FROM policy_bootstrap_candidate WHERE device_guid = NEW.device_guid;
END;

CREATE TRIGGER IF NOT EXISTS invalidate_candidate_policy_team
AFTER UPDATE OF team_guid ON policy_device
WHEN NEW.team_guid IS NOT OLD.team_guid
BEGIN
    DELETE FROM policy_bootstrap_candidate WHERE device_guid = OLD.guid;
END;

CREATE TRIGGER IF NOT EXISTS invalidate_bootstrap_team_insert
AFTER INSERT ON policy_device
WHEN NEW.team_guid IS NOT NULL
BEGIN
    DELETE FROM policy_bootstrap WHERE device_guid = NEW.guid;
    DELETE FROM policy_bootstrap_candidate WHERE device_guid = NEW.guid;
END;

CREATE TRIGGER IF NOT EXISTS invalidate_bootstrap_team_delete
AFTER DELETE ON policy_device
BEGIN
    DELETE FROM policy_bootstrap WHERE device_guid = OLD.guid;
    DELETE FROM policy_bootstrap_candidate WHERE device_guid = OLD.guid;
END;

-- Older servers left singleton requests live when another peer registered.
-- Do not drop recovery for an enrollment or an explicitly selected peer.
DELETE FROM policy_bootstrap
WHERE enrollment_id IS NULL
  AND request_id NOT GLOB 'host-v1:*'
  AND NOT EXISTS (SELECT 1 FROM policy_bootstrap_candidate c WHERE c.request_id = policy_bootstrap.request_id)
  AND EXISTS (
      SELECT 1 FROM peer p JOIN peer other ON other.uuid = p.uuid AND other.guid != p.guid
      WHERE p.guid = policy_bootstrap.peer_guid
  );

-- This evidence must outlive bootstrap approval and password lease expiry.
-- Never rebind it when a mutable peer registration changes.
CREATE TABLE IF NOT EXISTS policy_enrollment_host (
    enrollment_id TEXT PRIMARY KEY NOT NULL REFERENCES policy_enrollment(id) ON DELETE CASCADE,
    peer_guid BLOB NOT NULL,
    peer_id TEXT NOT NULL,
    device_uuid BLOB NOT NULL,
    peer_pk BLOB NOT NULL CHECK(length(peer_pk) = 32),
    peer_team BLOB
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS policy_host_guid ON policy_enrollment_host(peer_guid);
CREATE INDEX IF NOT EXISTS policy_host_id ON policy_enrollment_host(peer_id);

INSERT OR IGNORE INTO policy_enrollment_host
    (enrollment_id, peer_guid, peer_id, device_uuid, peer_pk, peer_team)
SELECT w.enrollment_id, w.peer_guid, w.peer_id, w.device_uuid, w.peer_pk, w.peer_team
FROM policy_device_password w
JOIN policy_enrollment e ON e.id = w.enrollment_id
JOIN policy_device d ON d.guid = e.device_guid
JOIN peer p ON p.guid = w.peer_guid
WHERE e.revoked_revision IS NULL AND p.status = 1 AND p.id = w.peer_id COLLATE BINARY
    AND p.uuid = w.device_uuid AND p.pk = w.peer_pk AND p.team_guid IS w.peer_team
    AND (d.team_guid IS NULL OR d.team_guid = p.team_guid)
    AND (w.approved_team IS NULL OR w.approved_team = p.team_guid);

CREATE TABLE IF NOT EXISTS policy_instance (
    enrollment_id TEXT PRIMARY KEY NOT NULL REFERENCES policy_enrollment(id) ON DELETE CASCADE,
    instance_id TEXT NOT NULL,
    expires_at INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS policy_recovery (
    request_id TEXT PRIMARY KEY NOT NULL,
    enrollment_id TEXT NOT NULL REFERENCES policy_enrollment(id) ON DELETE CASCADE,
    instance_id TEXT NOT NULL,
    public_key BLOB NOT NULL CHECK(length(public_key) = 32),
    peer_guid BLOB NOT NULL,
    peer_id TEXT NOT NULL,
    peer_pk BLOB NOT NULL CHECK(length(peer_pk) = 32),
    registered_pk BLOB NOT NULL,
    peer_team BLOB,
    reason TEXT NOT NULL,
    state TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    replacement_id TEXT REFERENCES policy_enrollment(id),
    UNIQUE (enrollment_id, instance_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS policy_recovery_expiry ON policy_recovery(expires_at);
CREATE INDEX IF NOT EXISTS policy_recovery_replacement ON policy_recovery(replacement_id) WHERE replacement_id IS NOT NULL;

-- An operator's selection is conditional on a subsequent, dual-signed recovery.
CREATE TABLE IF NOT EXISTS policy_host_verification (
    enrollment_id TEXT PRIMARY KEY NOT NULL REFERENCES policy_enrollment(id) ON DELETE CASCADE,
    admin_guid BLOB NOT NULL,
    peer_guid BLOB NOT NULL,
    selection TEXT NOT NULL,
    signaled_at INTEGER,
    expires_at INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TRIGGER IF NOT EXISTS invalidate_verification_instance
AFTER UPDATE ON policy_instance
WHEN OLD.instance_id != NEW.instance_id OR OLD.expires_at <= unixepoch()
BEGIN
    DELETE FROM policy_host_verification WHERE enrollment_id = OLD.enrollment_id;
END;

CREATE TRIGGER IF NOT EXISTS invalidate_verification_peer
AFTER UPDATE OF guid, id, uuid, pk, status, team_guid ON peer
WHEN NEW.guid IS NOT OLD.guid OR NEW.id IS NOT OLD.id COLLATE BINARY OR NEW.uuid IS NOT OLD.uuid
  OR NEW.pk IS NOT OLD.pk OR NEW.status IS NOT OLD.status OR NEW.team_guid IS NOT OLD.team_guid
BEGIN
    UPDATE policy_host_verification SET expires_at = 0 WHERE peer_guid = OLD.guid;
END;

CREATE TRIGGER IF NOT EXISTS invalidate_verification_peer_delete
AFTER DELETE ON peer
BEGIN
    UPDATE policy_host_verification SET expires_at = 0 WHERE peer_guid = OLD.guid;
END;
