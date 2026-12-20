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
