-- Rows awaiting an eligible admission are revocable before receipt redemption.
CREATE TABLE IF NOT EXISTS remember_token (
    management_id TEXT PRIMARY KEY NOT NULL,
    token_type TEXT NOT NULL CHECK(token_type IN ('client','account')),
    source TEXT NOT NULL CHECK(source IN ('managed','personal')),
    enrollment_id TEXT NOT NULL,
    peer_guid BLOB NOT NULL,
    peer_id TEXT NOT NULL,
    client_guid BLOB NOT NULL,
    client_id TEXT NOT NULL,
    user_guid BLOB,
    mode TEXT NOT NULL,
    scope TEXT NOT NULL,
    proof_pk BLOB,
    account_box BLOB,
    access_generation INTEGER NOT NULL,
    reset_generation INTEGER NOT NULL,
    personal_generation INTEGER NOT NULL,
    attempt_hash TEXT NOT NULL,
    decision_nonce TEXT,
    created_at INTEGER NOT NULL,
    issued_at INTEGER,
    last_used_at INTEGER,
    expires_at INTEGER NOT NULL,
    last_sync INTEGER NOT NULL,
    revoked_at INTEGER,
    CHECK ((token_type = 'account') = (user_guid IS NOT NULL)),
    CHECK (token_type = 'account' OR account_box IS NULL)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS remember_client ON remember_token(client_guid) WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS remember_user ON remember_token(user_guid) WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS remember_host ON remember_token(peer_guid) WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS remember_reset (
    peer_guid BLOB PRIMARY KEY NOT NULL,
    reset_generation INTEGER NOT NULL,
    personal_generation INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS remember_spent (
    digest TEXT PRIMARY KEY NOT NULL,
    expires_at INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS remember_spent_expiry ON remember_spent(expires_at);

-- token_id is set only for sessions started with a token, never a password.
CREATE TABLE IF NOT EXISTS remember_session (
    nonce TEXT PRIMARY KEY NOT NULL,
    binding TEXT NOT NULL,
    token_id TEXT,
    expires_at INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS remember_session_expiry ON remember_session(expires_at);

CREATE TABLE IF NOT EXISTS remember_revocation (
    preview TEXT PRIMARY KEY NOT NULL,
    actor BLOB NOT NULL,
    selector TEXT NOT NULL,
    affected INTEGER NOT NULL
) WITHOUT ROWID;

-- Keep the address-book authorization predicate shared by requests and triggers.
CREATE VIEW IF NOT EXISTS remember_membership AS
SELECT u.guid AS user_guid, p.guid AS peer_guid
FROM ab_peer x JOIN peer p ON p.id = x.id AND (x.peer IS NULL OR x.peer = p.guid)
JOIN ab a ON a.guid = x.ab JOIN user u ON u.status = 1
WHERE p.status = 1 AND x.deleted_at IS NULL AND (
    (a.owner = u.guid AND (a.personal = 1 OR u.role <> 3))
    OR (a.personal = 0 AND (u.role = 1 OR (a.team_guid = u.team AND (
        u.role = 2 OR EXISTS (
            SELECT 1 FROM ab_rule r WHERE r.ab = a.guid AND r.rule >= 1
              AND (r.user = u.guid OR (u.role <> 3 AND r.grp = u.grp))
        )
    ))))
);

CREATE VIEW IF NOT EXISTS remember_lost_membership AS
SELECT t.management_id FROM remember_token t
WHERE t.token_type = 'account' AND t.revoked_at IS NULL AND NOT EXISTS (
    SELECT 1 FROM remember_membership m WHERE m.user_guid = t.user_guid AND m.peer_guid = t.peer_guid
);

CREATE TRIGGER IF NOT EXISTS remember_ab_peer_delete
AFTER DELETE ON ab_peer BEGIN
    UPDATE remember_token SET revoked_at = unixepoch(), account_box = NULL
    WHERE management_id IN remember_lost_membership;
END;
CREATE TRIGGER IF NOT EXISTS remember_ab_peer_update
AFTER UPDATE OF id, peer, ab, deleted_at ON ab_peer BEGIN
    UPDATE remember_token SET revoked_at = unixepoch(), account_box = NULL
    WHERE management_id IN remember_lost_membership;
END;
CREATE TRIGGER IF NOT EXISTS remember_ab_rule_delete
AFTER DELETE ON ab_rule BEGIN
    UPDATE remember_token SET revoked_at = unixepoch(), account_box = NULL
    WHERE management_id IN remember_lost_membership;
END;
CREATE TRIGGER IF NOT EXISTS remember_ab_rule_update
AFTER UPDATE OF ab, user, grp, rule ON ab_rule BEGIN
    UPDATE remember_token SET revoked_at = unixepoch(), account_box = NULL
    WHERE management_id IN remember_lost_membership;
END;
CREATE TRIGGER IF NOT EXISTS remember_ab_delete
AFTER DELETE ON ab BEGIN
    UPDATE remember_token SET revoked_at = unixepoch(), account_box = NULL
    WHERE management_id IN remember_lost_membership;
END;
CREATE TRIGGER IF NOT EXISTS remember_ab_update
AFTER UPDATE OF guid, owner, personal, team_guid ON ab BEGIN
    UPDATE remember_token SET revoked_at = unixepoch(), account_box = NULL
    WHERE management_id IN remember_lost_membership;
END;
CREATE TRIGGER IF NOT EXISTS remember_user_delete
AFTER DELETE ON user BEGIN
    UPDATE remember_token SET revoked_at = unixepoch(), account_box = NULL
    WHERE management_id IN remember_lost_membership;
END;
CREATE TRIGGER IF NOT EXISTS remember_user_update
AFTER UPDATE OF guid, status, team, role, grp ON user BEGIN
    UPDATE remember_token SET revoked_at = unixepoch(), account_box = NULL
    WHERE management_id IN remember_lost_membership;
END;

CREATE TRIGGER IF NOT EXISTS remember_managed_generation
AFTER UPDATE OF access_generation ON policy_password_v2
WHEN NEW.access_generation <> OLD.access_generation BEGIN
    UPDATE remember_token SET revoked_at = unixepoch(), account_box = NULL
    WHERE peer_guid = OLD.peer_guid AND source = 'managed' AND revoked_at IS NULL;
END;

CREATE TRIGGER IF NOT EXISTS remember_peer_changed
AFTER UPDATE OF guid, uuid, pk, status, id ON peer
WHEN NEW.guid IS NOT OLD.guid OR NEW.uuid IS NOT OLD.uuid OR NEW.pk IS NOT OLD.pk
  OR NEW.status IS NOT OLD.status OR NEW.id IS NOT OLD.id COLLATE BINARY BEGIN
    UPDATE remember_token SET revoked_at = unixepoch(), account_box = NULL
    WHERE revoked_at IS NULL AND (peer_guid = OLD.guid OR
        (client_guid = OLD.guid AND token_type = 'client' AND
         (NEW.guid IS NOT OLD.guid OR NEW.uuid IS NOT OLD.uuid OR NEW.pk IS NOT OLD.pk OR NEW.status IS NOT OLD.status)));
END;
CREATE TRIGGER IF NOT EXISTS remember_peer_deleted
AFTER DELETE ON peer BEGIN
    UPDATE remember_token SET revoked_at = unixepoch(), account_box = NULL
    WHERE revoked_at IS NULL AND (peer_guid = OLD.guid OR
        (client_guid = OLD.guid AND token_type = 'client'));
END;
CREATE TRIGGER IF NOT EXISTS remember_enrollment_revoked
AFTER UPDATE OF revoked_revision ON policy_enrollment WHEN NEW.revoked_revision IS NOT NULL BEGIN
    UPDATE remember_token SET revoked_at = unixepoch(), account_box = NULL
    WHERE enrollment_id = OLD.id AND revoked_at IS NULL;
END;

-- The signed grant expires in 30 seconds. Only its admitted session can extend this binding.
CREATE TABLE IF NOT EXISTS remember_managed (
    management_id TEXT PRIMARY KEY NOT NULL,
    attempt_hash TEXT NOT NULL UNIQUE,
    user_guid BLOB NOT NULL,
    token_hash BLOB NOT NULL,
    enrollment_id TEXT NOT NULL,
    peer_guid BLOB NOT NULL,
    access_generation INTEGER NOT NULL,
    reset_generation INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS remember_managed_expiry ON remember_managed(expires_at);
CREATE INDEX IF NOT EXISTS remember_managed_session ON remember_managed(token_hash);
CREATE INDEX IF NOT EXISTS remember_managed_host ON remember_managed(peer_guid);

CREATE TRIGGER IF NOT EXISTS remember_managed_sign_out
AFTER DELETE ON api_session BEGIN
    DELETE FROM remember_managed WHERE token_hash = OLD.token_hash;
END;
CREATE TRIGGER IF NOT EXISTS remember_managed_revoke
AFTER UPDATE OF access_generation, invalidated, local_blocked, activated ON policy_password_v2
WHEN NEW.access_generation != OLD.access_generation OR NEW.invalidated OR NEW.local_blocked OR NOT NEW.activated
BEGIN
    DELETE FROM remember_managed WHERE peer_guid = OLD.peer_guid;
END;

-- A login-supplied device ID may set peer.user. Only an explicit approval verifies it.
CREATE TABLE IF NOT EXISTS policy_verified_owner (
    peer_guid BLOB PRIMARY KEY NOT NULL,
    user_guid BLOB NOT NULL,
    enrollment_id TEXT NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS policy_owner_user ON policy_verified_owner(user_guid);
CREATE INDEX IF NOT EXISTS policy_owner_enrollment ON policy_verified_owner(enrollment_id);

CREATE TRIGGER IF NOT EXISTS policy_owner_peer_changed
AFTER UPDATE OF guid, user, id, uuid, pk, status, team_guid ON peer
WHEN NEW.guid IS NOT OLD.guid OR NEW.user IS NOT OLD.user OR NEW.id IS NOT OLD.id COLLATE BINARY
  OR NEW.uuid IS NOT OLD.uuid OR NEW.pk IS NOT OLD.pk OR NEW.status IS NOT OLD.status
  OR NEW.team_guid IS NOT OLD.team_guid
BEGIN
    DELETE FROM policy_verified_owner WHERE peer_guid = OLD.guid;
END;
CREATE TRIGGER IF NOT EXISTS policy_owner_peer_deleted
AFTER DELETE ON peer BEGIN
    DELETE FROM policy_verified_owner WHERE peer_guid = OLD.guid;
END;
CREATE TRIGGER IF NOT EXISTS policy_owner_user_changed
AFTER UPDATE OF guid, status, team ON user
WHEN NEW.guid IS NOT OLD.guid OR NEW.status IS NOT OLD.status OR NEW.team IS NOT OLD.team
BEGIN
    DELETE FROM policy_verified_owner WHERE user_guid = OLD.guid;
END;
CREATE TRIGGER IF NOT EXISTS policy_owner_user_deleted
AFTER DELETE ON user BEGIN
    DELETE FROM policy_verified_owner WHERE user_guid = OLD.guid;
END;
CREATE TRIGGER IF NOT EXISTS policy_owner_enrollment_changed
AFTER UPDATE OF id, revoked_revision, device_guid, public_key, authority, signer_sha256, platform ON policy_enrollment
WHEN NEW.id IS NOT OLD.id OR NEW.revoked_revision IS NOT OLD.revoked_revision OR NEW.device_guid IS NOT OLD.device_guid
  OR NEW.public_key IS NOT OLD.public_key OR NEW.authority IS NOT OLD.authority
  OR NEW.signer_sha256 IS NOT OLD.signer_sha256 OR NEW.platform IS NOT OLD.platform
BEGIN
    DELETE FROM policy_verified_owner WHERE enrollment_id = OLD.id;
END;
CREATE TRIGGER IF NOT EXISTS policy_owner_enrollment_deleted
AFTER DELETE ON policy_enrollment BEGIN
    DELETE FROM policy_verified_owner WHERE enrollment_id = OLD.id;
END;
CREATE TRIGGER IF NOT EXISTS remember_managed_unverified
AFTER DELETE ON policy_verified_owner BEGIN
    DELETE FROM remember_managed WHERE peer_guid = OLD.peer_guid AND user_guid = OLD.user_guid;
END;
CREATE TRIGGER IF NOT EXISTS remember_managed_transferred
AFTER UPDATE ON policy_verified_owner
WHEN NEW.user_guid != OLD.user_guid OR NEW.peer_guid != OLD.peer_guid OR NEW.enrollment_id != OLD.enrollment_id
BEGIN
    DELETE FROM remember_managed WHERE peer_guid = OLD.peer_guid AND user_guid = OLD.user_guid;
END;
