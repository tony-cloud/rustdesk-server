-- Rotation changes the delivery candidate before the host can confirm installation.
CREATE TABLE IF NOT EXISTS policy_password_confirmed (
    device_guid TEXT PRIMARY KEY NOT NULL,
    access_generation INTEGER NOT NULL,
    password_epoch INTEGER NOT NULL,
    ciphertext BLOB NOT NULL
) WITHOUT ROWID;

-- A signed reply proves an offer, but only the host can confirm installation.
CREATE TABLE IF NOT EXISTS policy_password_offered (
    device_guid TEXT PRIMARY KEY NOT NULL,
    enrollment_id TEXT NOT NULL,
    peer_guid BLOB NOT NULL,
    access_generation INTEGER NOT NULL,
    password_epoch INTEGER NOT NULL
) WITHOUT ROWID;

INSERT OR IGNORE INTO policy_password_confirmed
SELECT device_guid, access_generation, password_epoch, ciphertext
FROM policy_password_v2
WHERE activated AND NOT local_blocked AND NOT invalidated AND ciphertext IS NOT NULL
  AND password_epoch > 0 AND ack_revision = delivery_revision
  AND NOT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'trigger' AND name = 'password_confirmed_install');

CREATE TRIGGER IF NOT EXISTS password_confirmed_install
AFTER UPDATE OF ack_revision ON policy_password_v2
WHEN NEW.activated AND NOT NEW.local_blocked AND NOT NEW.invalidated AND NEW.ciphertext IS NOT NULL
  AND NEW.password_epoch > 0 AND NEW.ack_revision = NEW.delivery_revision
  AND OLD.ack_revision IS NOT NEW.ack_revision
BEGIN
    INSERT INTO policy_password_confirmed VALUES
        (NEW.device_guid, NEW.access_generation, NEW.password_epoch, NEW.ciphertext)
    ON CONFLICT(device_guid) DO UPDATE SET access_generation = excluded.access_generation,
        password_epoch = excluded.password_epoch, ciphertext = excluded.ciphertext;
    DELETE FROM policy_password_offered WHERE device_guid = NEW.device_guid;
END;

CREATE TRIGGER IF NOT EXISTS password_confirmed_revoke
AFTER UPDATE ON policy_password_v2
WHEN NEW.access_generation != OLD.access_generation OR NEW.enrollment_id != OLD.enrollment_id
  OR NEW.peer_guid != OLD.peer_guid OR NEW.invalidated OR NEW.local_blocked
  OR NOT NEW.activated OR NEW.ciphertext IS NULL
BEGIN
    DELETE FROM policy_password_confirmed WHERE device_guid = OLD.device_guid;
    DELETE FROM policy_password_offered WHERE device_guid = OLD.device_guid;
END;
CREATE TRIGGER IF NOT EXISTS password_confirmed_delete
AFTER DELETE ON policy_password_v2 BEGIN
    DELETE FROM policy_password_confirmed WHERE device_guid = OLD.device_guid;
    DELETE FROM policy_password_offered WHERE device_guid = OLD.device_guid;
END;

-- Replace the pre-upgrade view, which treated the rotation deadline as expiration.
DROP VIEW IF EXISTS policy_password_status_v2;
CREATE VIEW policy_password_status_v2 AS
SELECT v.device_guid, v.peer_guid, h.peer_id, v.approved_team,
       NULL AS expires_at, CASE WHEN c.password_epoch IS NULL THEN 'pending' ELSE 'active' END AS state
FROM policy_password_v2 v
LEFT JOIN policy_password_confirmed c ON c.device_guid = v.device_guid AND c.access_generation = v.access_generation
JOIN policy_enrollment e ON e.id = v.enrollment_id AND e.device_guid = v.device_guid
JOIN policy_enrollment_host h ON h.enrollment_id = e.id AND h.peer_guid = v.peer_guid
JOIN peer p ON p.guid = h.peer_guid
JOIN policy_device d ON d.guid = e.device_guid
LEFT JOIN policy_group g ON g.id = d.group_id
LEFT JOIN policy_password_scope t ON t.scope_kind = 'tenant' AND t.activated
    AND replace(t.scope_id,'-','') = lower(hex(p.team_guid))
LEFT JOIN policy_password_scope s ON s.scope_kind = 'group' AND s.activated AND s.scope_id = d.group_id
WHERE e.revoked_revision IS NULL AND p.status = 1 AND p.id = h.peer_id COLLATE BINARY
  AND p.pk = h.peer_pk AND p.uuid = h.device_uuid AND p.team_guid IS h.peer_team
  AND (d.team_guid IS NULL OR d.team_guid = p.team_guid)
  AND (d.group_id IS NULL OR (g.id IS NOT NULL AND (g.team_guid IS NULL OR g.team_guid = p.team_guid)))
  AND v.activated AND NOT v.local_blocked AND NOT v.invalidated AND v.ciphertext IS NOT NULL
  AND (t.effect = 'allow' OR s.effect = 'allow') AND t.effect IS NOT 'deny' AND s.effect IS NOT 'deny'
  AND NOT EXISTS(SELECT 1 FROM peer x WHERE x.uuid = h.device_uuid AND
      (x.status != 1 OR (x.team_guid IS NOT NULL AND x.team_guid IS NOT p.team_guid)))
  AND NOT EXISTS(SELECT 1 FROM policy_recovery r WHERE r.enrollment_id = e.id AND r.state = 'conflict')
  AND NOT EXISTS(SELECT 1 FROM policy_enrollment_host x JOIN policy_enrollment y ON y.id = x.enrollment_id
      WHERE x.peer_guid = h.peer_guid AND y.id != e.id AND y.revoked_revision IS NULL);
