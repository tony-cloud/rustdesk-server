-- Multi-tenant isolation, explicit peer grants, connection ownership, and programmatic API keys.

ALTER TABLE peer ADD COLUMN team_guid BLOB REFERENCES team(guid);
UPDATE peer SET team_guid = (
    SELECT t.guid FROM user u JOIN team t ON t.guid = u.team WHERE u.guid = peer.user
) WHERE user IS NOT NULL;
CREATE INDEX IF NOT EXISTS peer_team_online ON peer(team_guid, last_online);

ALTER TABLE ab ADD COLUMN team_guid BLOB REFERENCES team(guid);
UPDATE ab SET team_guid = (
    SELECT t.guid FROM user u JOIN team t ON t.guid = u.team WHERE u.guid = ab.owner
);
UPDATE ab SET team_guid = X'018f255622f77778a006702ca5c23714'
WHERE guid = X'018f255623117efa9d25470a9160c6d7' AND team_guid IS NULL;
DROP INDEX IF EXISTS index_ab_name;
CREATE UNIQUE INDEX index_ab_name ON ab(team_guid, name);

DROP INDEX IF EXISTS index_grp_name;
CREATE UNIQUE INDEX index_grp_name ON grp(team, name);

UPDATE user SET email = NULL WHERE email IS NOT NULL AND trim(email) = '';

CREATE TABLE IF NOT EXISTS peer_grant (
    id BLOB PRIMARY KEY NOT NULL,
    peer_guid BLOB NOT NULL REFERENCES peer(guid) ON DELETE CASCADE,
    user_guid BLOB REFERENCES user(guid) ON DELETE CASCADE,
    ab_guid BLOB REFERENCES ab(guid) ON DELETE CASCADE,
    created_at INTEGER NOT NULL DEFAULT(unixepoch()),
    CHECK ((user_guid IS NULL) <> (ab_guid IS NULL))
) WITHOUT ROWID;
CREATE UNIQUE INDEX IF NOT EXISTS peer_grant_user ON peer_grant(peer_guid, user_guid)
    WHERE user_guid IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS peer_grant_book ON peer_grant(peer_guid, ab_guid)
    WHERE ab_guid IS NOT NULL;

ALTER TABLE conn_history ADD COLUMN team_guid BLOB REFERENCES team(guid);
ALTER TABLE conn_history ADD COLUMN peer_guid BLOB;
ALTER TABLE conn_history ADD COLUMN account_note TEXT;
CREATE INDEX IF NOT EXISTS conn_history_team_started ON conn_history(team_guid, started_at);

CREATE TABLE IF NOT EXISTS api_key (
    id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 16),
    user_guid BLOB NOT NULL REFERENCES user(guid) ON DELETE CASCADE,
    team_guid BLOB NOT NULL REFERENCES team(guid),
    name TEXT NOT NULL CHECK(length(trim(name)) BETWEEN 1 AND 100),
    prefix TEXT NOT NULL,
    key_hash BLOB NOT NULL UNIQUE CHECK(length(key_hash) = 32),
    scopes TEXT NOT NULL CHECK(json_valid(scopes) AND json_type(scopes) = 'array'),
    expires_at INTEGER,
    last_used_at INTEGER,
    created_at INTEGER NOT NULL DEFAULT(unixepoch()),
    revoked_at INTEGER
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS api_key_owner ON api_key(user_guid, created_at);
CREATE INDEX IF NOT EXISTS api_key_team ON api_key(team_guid, created_at);

CREATE TRIGGER IF NOT EXISTS revoke_api_keys_user_change
AFTER UPDATE OF password, status, role, grp, team, tfa ON user
WHEN NEW.password IS NOT OLD.password OR NEW.status IS NOT OLD.status
  OR NEW.role IS NOT OLD.role OR NEW.grp IS NOT OLD.grp
  OR NEW.team IS NOT OLD.team OR NEW.tfa IS NOT OLD.tfa
BEGIN
    UPDATE api_key SET revoked_at = coalesce(revoked_at, unixepoch()) WHERE user_guid = OLD.guid;
END;

CREATE TRIGGER IF NOT EXISTS delete_api_keys_user_delete
AFTER DELETE ON user
BEGIN
    DELETE FROM api_key WHERE user_guid = OLD.guid;
END;

ALTER TABLE policy_device ADD COLUMN team_guid BLOB REFERENCES team(guid);
ALTER TABLE policy_audit ADD COLUMN team_guid BLOB REFERENCES team(guid);
CREATE INDEX IF NOT EXISTS policy_device_team ON policy_device(team_guid);
CREATE INDEX IF NOT EXISTS policy_audit_team_id ON policy_audit(team_guid, id);

CREATE TEMP TABLE saved_groups AS
    SELECT guid, group_id FROM policy_device WHERE group_id IS NOT NULL;
CREATE TEMP TABLE saved_templates AS
    SELECT device_guid, template_id FROM policy_device_template;

CREATE TABLE policy_group_next (
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL,
    team_guid BLOB REFERENCES team(guid),
    UNIQUE(team_guid, name)
);
INSERT INTO policy_group_next(id, name) SELECT id, name FROM policy_group;
DROP TABLE policy_group;
ALTER TABLE policy_group_next RENAME TO policy_group;
CREATE UNIQUE INDEX policy_group_global_name ON policy_group(name) WHERE team_guid IS NULL;
UPDATE policy_device SET group_id = (SELECT group_id FROM saved_groups WHERE guid = policy_device.guid)
WHERE guid IN (SELECT guid FROM saved_groups);
DROP TABLE saved_groups;

CREATE TABLE policy_template_next (
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    is_default INTEGER NOT NULL DEFAULT 0 CHECK(is_default IN (0, 1)),
    created_at INTEGER NOT NULL DEFAULT(unixepoch()),
    updated_at INTEGER NOT NULL DEFAULT(unixepoch()),
    team_guid BLOB REFERENCES team(guid),
    UNIQUE(team_guid, name)
);
INSERT INTO policy_template_next(id, name, description, is_default, created_at, updated_at)
    SELECT id, name, description, is_default, created_at, updated_at FROM policy_template;
DROP TABLE policy_template;
ALTER TABLE policy_template_next RENAME TO policy_template;
CREATE UNIQUE INDEX policy_template_global_name ON policy_template(name) WHERE team_guid IS NULL;
CREATE UNIQUE INDEX policy_template_single_default ON policy_template(is_default)
    WHERE team_guid IS NULL AND is_default = 1;
CREATE UNIQUE INDEX policy_template_tenant_default ON policy_template(team_guid)
    WHERE team_guid IS NOT NULL AND is_default = 1;
INSERT OR IGNORE INTO policy_device_template(device_guid, template_id)
    SELECT device_guid, template_id FROM saved_templates;
DROP TABLE saved_templates;
