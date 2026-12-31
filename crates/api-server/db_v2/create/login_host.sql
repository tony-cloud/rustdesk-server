CREATE TABLE IF NOT EXISTS pending_login_host (
    token_hash BLOB PRIMARY KEY NOT NULL,
    id TEXT COLLATE BINARY NOT NULL,
    uuid BLOB NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS pending_login_host_id ON pending_login_host(id);

CREATE TRIGGER IF NOT EXISTS login_host_sign_out
AFTER DELETE ON api_session BEGIN
    DELETE FROM pending_login_host WHERE token_hash = OLD.token_hash;
END;

CREATE TRIGGER IF NOT EXISTS login_host_remove
AFTER DELETE ON ab_peer BEGIN
    DELETE FROM pending_login_host
    WHERE id = OLD.id AND token_hash IN (
        SELECT s.token_hash FROM api_session s JOIN ab a ON a.owner = s.user
        WHERE a.guid = OLD.ab AND a.personal = 1
    );
END;

-- hbbs inserts the peer on a separate connection. Only its first registration
-- may claim the pending login, even if the UUID differs or the claim is denied.
CREATE TRIGGER IF NOT EXISTS login_host_register
AFTER INSERT ON peer
WHEN EXISTS (SELECT 1 FROM pending_login_host WHERE id = NEW.id)
BEGIN
    UPDATE peer SET user = claim.owner, team_guid = COALESCE(peer.team_guid, claim.team)
    FROM (
        SELECT MIN(u.guid) AS owner, MIN(u.team) AS team
        FROM pending_login_host h JOIN api_session s ON s.token_hash = h.token_hash
        JOIN user u ON u.guid = s.user AND u.status = 1
        WHERE h.id = NEW.id AND h.uuid = NEW.uuid
          AND COALESCE(s.last_active_at, s.created_at) > datetime('now', printf('-%d hours',
              COALESCE((SELECT MAX(1, MIN(8760, CAST(value AS INTEGER))) FROM settings
                        WHERE key = 'session_lifetime_hours'), 2160)))
        GROUP BY h.id HAVING COUNT(DISTINCT u.guid) = 1
    ) AS claim
    WHERE peer.guid = NEW.guid AND peer.status = 1 AND peer.user IS NULL
      AND (peer.team_guid IS NULL OR peer.team_guid = claim.team);

    -- Registration supplies only the IP. Personal book reads fill in live system details.
    INSERT INTO ab_peer (guid, ab, peer, id, note, info)
    SELECT randomblob(16), a.guid, p.guid, p.id, '',
           json_object('id', p.id, 'hostname', NULL, 'username', NULL, 'platform', '')
    FROM peer p JOIN ab a ON a.owner = p.user AND a.personal = 1
    WHERE changes() = 1 AND p.guid = NEW.guid
    ON CONFLICT DO NOTHING;

    DELETE FROM pending_login_host WHERE id = NEW.id;
END;
