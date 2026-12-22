-- Kept outside the SQLx migration ledger so older servers can reopen the database.
CREATE TABLE IF NOT EXISTS policy_password_scope (
    scope_kind TEXT NOT NULL CHECK(scope_kind IN ('tenant','group')),
    scope_id TEXT NOT NULL,
    effect TEXT NOT NULL CHECK(effect IN ('inherit','allow','deny')),
    interval_seconds INTEGER CHECK(interval_seconds IS NULL OR (effect = 'allow' AND interval_seconds BETWEEN 3600 AND 2592000)),
    activated INTEGER NOT NULL,
    PRIMARY KEY(scope_kind,scope_id)
) WITHOUT ROWID;

-- The pin and local block outlive enrollment replacement and v1 lease deletion.
CREATE TABLE IF NOT EXISTS policy_password_v2 (
    device_guid TEXT PRIMARY KEY NOT NULL,
    enrollment_id TEXT NOT NULL,
    peer_guid BLOB NOT NULL,
    approved_team BLOB,
    activated INTEGER NOT NULL DEFAULT 0,
    local_blocked INTEGER NOT NULL DEFAULT 0,
    invalidated INTEGER NOT NULL DEFAULT 0,
    delivery_revision INTEGER NOT NULL DEFAULT 0,
    access_generation INTEGER NOT NULL DEFAULT 0,
    password_epoch INTEGER NOT NULL DEFAULT 0,
    ack_revision INTEGER,
    issued_at INTEGER NOT NULL DEFAULT 0,
    password_deadline INTEGER NOT NULL DEFAULT 0,
    lease_expires_at INTEGER NOT NULL DEFAULT 0,
    ciphertext BLOB,
    sealed_password BLOB,
    legacy_expires_at INTEGER,
    last_contact INTEGER
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS policy_password_due ON policy_password_v2(password_deadline)
    WHERE ciphertext IS NOT NULL;
CREATE INDEX IF NOT EXISTS policy_password_binding ON policy_password_v2(peer_guid);

CREATE VIEW IF NOT EXISTS policy_password_pins AS
SELECT e.id AS enrollment_id
FROM policy_enrollment e
JOIN policy_device d ON d.guid = e.device_guid
LEFT JOIN policy_enrollment_host h ON h.enrollment_id = e.id
LEFT JOIN policy_device_password w ON w.enrollment_id = e.id
LEFT JOIN policy_password_v2 v ON v.device_guid = e.device_guid OR v.peer_guid IN (h.peer_guid,w.peer_guid)
WHERE v.activated OR v.local_blocked OR EXISTS (
    SELECT 1 FROM policy_password_scope s WHERE s.activated AND (
        (s.scope_kind = 'group' AND s.scope_id = d.group_id)
        OR (s.scope_kind = 'tenant' AND replace(s.scope_id,'-','') IN (lower(hex(h.peer_team)),lower(hex(w.peer_team))))
    )
);

-- Enforce the pin even on a rollback to a server that only understands v1.
CREATE TRIGGER IF NOT EXISTS policy_password_stop_legacy
BEFORE INSERT ON policy_device_password
WHEN EXISTS(SELECT 1 FROM policy_password_pins WHERE enrollment_id = NEW.enrollment_id)
    OR EXISTS(SELECT 1 FROM peer p JOIN policy_password_scope s
        ON s.scope_kind = 'tenant' AND replace(s.scope_id,'-','') = lower(hex(p.team_guid))
        WHERE p.uuid = NEW.device_uuid AND s.activated)
BEGIN
    SELECT RAISE(IGNORE);
END;
CREATE TRIGGER IF NOT EXISTS policy_password_stop_legacy_update
BEFORE UPDATE ON policy_device_password
WHEN EXISTS(SELECT 1 FROM policy_password_pins WHERE enrollment_id = NEW.enrollment_id)
    OR EXISTS(SELECT 1 FROM peer p JOIN policy_password_scope s
        ON s.scope_kind = 'tenant' AND replace(s.scope_id,'-','') = lower(hex(p.team_guid))
        WHERE p.uuid = NEW.device_uuid AND s.activated)
BEGIN
    SELECT RAISE(IGNORE);
END;

CREATE TRIGGER IF NOT EXISTS policy_password_identity
AFTER UPDATE OF guid, id, uuid, pk, status, team_guid ON peer
WHEN NEW.guid IS NOT OLD.guid OR NEW.id IS NOT OLD.id COLLATE BINARY OR NEW.uuid IS NOT OLD.uuid
  OR NEW.pk IS NOT OLD.pk OR NEW.status IS NOT OLD.status OR NEW.team_guid IS NOT OLD.team_guid
BEGIN
    UPDATE policy_password_v2 SET invalidated = 1 WHERE peer_guid = OLD.guid;
END;
CREATE TRIGGER IF NOT EXISTS policy_password_identity_deleted
AFTER DELETE ON peer BEGIN
    UPDATE policy_password_v2 SET invalidated = 1 WHERE peer_guid = OLD.guid;
END;
CREATE TRIGGER IF NOT EXISTS policy_password_enrollment
AFTER UPDATE OF revoked_revision, device_guid, public_key, authority, signer_sha256, platform ON policy_enrollment
WHEN NEW.revoked_revision IS NOT OLD.revoked_revision OR NEW.device_guid IS NOT OLD.device_guid
  OR NEW.public_key IS NOT OLD.public_key OR NEW.authority IS NOT OLD.authority
  OR NEW.signer_sha256 IS NOT OLD.signer_sha256 OR NEW.platform IS NOT OLD.platform
BEGIN
    UPDATE policy_password_v2 SET invalidated = 1 WHERE enrollment_id = OLD.id;
END;
CREATE TRIGGER IF NOT EXISTS policy_password_enrollment_deleted
AFTER DELETE ON policy_enrollment BEGIN
    UPDATE policy_password_v2 SET invalidated = 1 WHERE enrollment_id = OLD.id;
END;
CREATE TRIGGER IF NOT EXISTS policy_password_assignment
AFTER UPDATE OF group_id, team_guid ON policy_device
WHEN NEW.group_id IS NOT OLD.group_id OR NEW.team_guid IS NOT OLD.team_guid
BEGIN
    UPDATE policy_password_v2 SET invalidated = (invalidated OR NEW.team_guid IS NOT OLD.team_guid)
        WHERE device_guid = OLD.guid;
END;
CREATE TRIGGER IF NOT EXISTS policy_password_invalidate
AFTER UPDATE OF invalidated ON policy_password_v2
BEGIN
    UPDATE policy_password_v2 SET access_generation = access_generation + activated,
        delivery_revision = delivery_revision + activated, ack_revision = NULL, ciphertext = NULL,
        sealed_password = NULL, issued_at = 0, password_deadline = 0, lease_expires_at = 0
        WHERE device_guid = NEW.device_guid;
END;

-- Temporary conflicts clear the current grant without discarding its approved
-- identity. The next eligible sync must issue a new epoch.
CREATE TRIGGER IF NOT EXISTS policy_password_sibling_insert
AFTER INSERT ON peer
WHEN NEW.status != 1 OR NEW.team_guid IS NOT NULL
BEGIN
    UPDATE policy_password_v2 SET invalidated = invalidated
     WHERE ciphertext IS NOT NULL AND enrollment_id IN (
        SELECT enrollment_id FROM policy_enrollment_host
        WHERE device_uuid = NEW.uuid AND peer_guid != NEW.guid
          AND (NEW.status != 1 OR (NEW.team_guid IS NOT NULL AND NEW.team_guid IS NOT peer_team))
     );
END;
CREATE TRIGGER IF NOT EXISTS policy_password_sibling_update
AFTER UPDATE OF uuid, status, team_guid ON peer
WHEN NEW.uuid IS NOT OLD.uuid OR NEW.status IS NOT OLD.status OR NEW.team_guid IS NOT OLD.team_guid
BEGIN
    UPDATE policy_password_v2 SET invalidated = invalidated
     WHERE ciphertext IS NOT NULL AND enrollment_id IN (
        SELECT enrollment_id FROM policy_enrollment_host
        WHERE device_uuid = NEW.uuid AND peer_guid != NEW.guid
          AND (NEW.status != 1 OR (NEW.team_guid IS NOT NULL AND NEW.team_guid IS NOT peer_team))
     );
END;
CREATE TRIGGER IF NOT EXISTS policy_password_recovery_insert
AFTER INSERT ON policy_recovery WHEN NEW.state = 'conflict'
BEGIN
    UPDATE policy_password_v2 SET invalidated = invalidated
     WHERE enrollment_id = NEW.enrollment_id AND ciphertext IS NOT NULL;
END;
CREATE TRIGGER IF NOT EXISTS policy_password_recovery_update
AFTER UPDATE OF state ON policy_recovery WHEN NEW.state = 'conflict' AND OLD.state != 'conflict'
BEGIN
    UPDATE policy_password_v2 SET invalidated = invalidated
     WHERE enrollment_id = NEW.enrollment_id AND ciphertext IS NOT NULL;
END;

CREATE VIEW IF NOT EXISTS policy_password_status_v2 AS
SELECT v.device_guid, v.peer_guid, h.peer_id, v.approved_team,
       min(v.password_deadline, v.lease_expires_at) AS expires_at,
       CASE WHEN min(v.password_deadline, v.lease_expires_at) <= unixepoch() THEN 'expired'
            WHEN v.ack_revision = v.delivery_revision THEN 'active'
            ELSE 'pending' END AS state
FROM policy_password_v2 v
JOIN policy_enrollment e ON e.id = v.enrollment_id AND e.device_guid = v.device_guid
JOIN policy_enrollment_host h ON h.enrollment_id = e.id AND h.peer_guid = v.peer_guid
JOIN peer p ON p.guid = h.peer_guid
JOIN policy_device d ON d.guid = e.device_guid
LEFT JOIN policy_group g ON g.id = d.group_id
WHERE e.revoked_revision IS NULL AND p.status = 1 AND p.id = h.peer_id COLLATE BINARY
  AND p.pk = h.peer_pk AND p.uuid = h.device_uuid AND p.team_guid IS h.peer_team
  AND (d.team_guid IS NULL OR d.team_guid = p.team_guid)
  AND (d.group_id IS NULL OR (g.id IS NOT NULL AND (g.team_guid IS NULL OR g.team_guid = p.team_guid)))
  AND v.activated AND NOT v.local_blocked AND NOT v.invalidated
  AND v.ciphertext IS NOT NULL
  AND NOT EXISTS(SELECT 1 FROM peer s WHERE s.uuid = h.device_uuid AND
      (s.status != 1 OR (s.team_guid IS NOT NULL AND s.team_guid IS NOT p.team_guid)))
  AND NOT EXISTS(SELECT 1 FROM policy_recovery r WHERE r.enrollment_id = e.id AND r.state = 'conflict');
