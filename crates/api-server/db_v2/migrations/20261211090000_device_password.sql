ALTER TABLE policy_authority ADD COLUMN password_key_sha256 TEXT;

-- A single challenge epoch per enrollment also serves as the public generation
-- for the active password. No credential or derivation key is stored here.
CREATE TABLE policy_device_password (
    enrollment_id TEXT PRIMARY KEY NOT NULL REFERENCES policy_enrollment(id) ON DELETE CASCADE,
    device_uuid BLOB NOT NULL,
    epoch TEXT NOT NULL DEFAULT (hex(randomblob(32))),
    peer_guid BLOB,
    peer_id TEXT,
    peer_pk BLOB,
    peer_team BLOB,
    approved_team BLOB,
    consent_id TEXT,
    expires_at INTEGER
) WITHOUT ROWID;
CREATE INDEX policy_password_uuid ON policy_device_password(device_uuid);
CREATE INDEX policy_password_peer ON policy_device_password(peer_guid);

-- Deleting the epoch invalidates outstanding proofs even if a previous
-- identity or tenant is restored before the next device sync.
CREATE TRIGGER invalidate_password_peer
AFTER UPDATE OF guid, id, uuid, pk, status, team_guid ON peer
WHEN NEW.guid IS NOT OLD.guid OR NEW.id IS NOT OLD.id OR NEW.uuid IS NOT OLD.uuid
  OR NEW.pk IS NOT OLD.pk OR NEW.status IS NOT OLD.status OR NEW.team_guid IS NOT OLD.team_guid
BEGIN
    DELETE FROM policy_device_password WHERE peer_guid = OLD.guid
        OR (peer_guid IS NULL AND device_uuid IN (OLD.uuid, NEW.uuid));
END;

CREATE TRIGGER invalidate_password_peer_delete
AFTER DELETE ON peer
BEGIN
    DELETE FROM policy_device_password WHERE peer_guid = OLD.guid
        OR (peer_guid IS NULL AND device_uuid = OLD.uuid);
END;

CREATE TRIGGER invalidate_password_policy_team
AFTER UPDATE OF team_guid ON policy_device
WHEN NEW.team_guid IS NOT OLD.team_guid
BEGIN
    DELETE FROM policy_device_password WHERE enrollment_id IN
        (SELECT id FROM policy_enrollment WHERE device_guid = OLD.guid);
END;

CREATE TRIGGER invalidate_password_enrollment
AFTER UPDATE OF revoked_revision, device_guid, public_key, authority, signer_sha256, platform ON policy_enrollment
WHEN NEW.revoked_revision IS NOT OLD.revoked_revision OR NEW.device_guid IS NOT OLD.device_guid
  OR NEW.public_key IS NOT OLD.public_key OR NEW.authority IS NOT OLD.authority
  OR NEW.signer_sha256 IS NOT OLD.signer_sha256 OR NEW.platform IS NOT OLD.platform
BEGIN
    DELETE FROM policy_device_password WHERE enrollment_id = OLD.id;
END;
