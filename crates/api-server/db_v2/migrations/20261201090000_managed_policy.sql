CREATE TABLE IF NOT EXISTS policy_authority (
    id integer PRIMARY KEY CHECK(id = 1),
    revision integer NOT NULL CHECK(typeof(revision) = 'integer' AND revision >= 0),
    catalog_sha256 text
);
INSERT OR IGNORE INTO policy_authority (id, revision) VALUES (1, 0);

CREATE TABLE IF NOT EXISTS policy_group (
    id text PRIMARY KEY NOT NULL,
    name text NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS policy_device (
    guid text PRIMARY KEY NOT NULL,
    group_id text REFERENCES policy_group(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS policy_device_group ON policy_device(group_id);

CREATE TABLE IF NOT EXISTS policy_scope (
    kind text NOT NULL CHECK(kind IN ('global', 'group', 'device')),
    id text NOT NULL,
    rules text NOT NULL CHECK(json_valid(rules)),
    PRIMARY KEY (kind, id)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS policy_audit (
    id integer PRIMARY KEY,
    revision integer NOT NULL,
    actor text NOT NULL,
    action text NOT NULL,
    target_kind text NOT NULL,
    target_id text NOT NULL,
    outcome text NOT NULL,
    scope_rules text CHECK(scope_rules IS NULL OR json_valid(scope_rules)),
    at integer NOT NULL DEFAULT(unixepoch())
);
CREATE INDEX IF NOT EXISTS policy_audit_scope
    ON policy_audit(target_kind, target_id, revision) WHERE scope_rules IS NOT NULL;

CREATE TABLE IF NOT EXISTS policy_enrollment (
    id text PRIMARY KEY NOT NULL,
    device_guid text NOT NULL REFERENCES policy_device(guid),
    public_key blob NOT NULL CHECK(length(public_key) = 32),
    authority text NOT NULL,
    signer_sha256 text NOT NULL,
    platform text NOT NULL CHECK(platform IN ('windows', 'macos', 'linux')),
    catalog_sha256 text NOT NULL,
    unsupported text NOT NULL DEFAULT '[]' CHECK(json_valid(unsupported)),
    enrolled_at integer NOT NULL DEFAULT(unixepoch()),
    revoked_revision integer,
    delivered_revision integer,
    applied_revision integer,
    effective_report text CHECK(effective_report IS NULL OR json_valid(effective_report)),
    last_sync_at integer,
    status text NOT NULL DEFAULT 'pending'
);
CREATE UNIQUE INDEX IF NOT EXISTS policy_active_enrollment
    ON policy_enrollment(device_guid) WHERE revoked_revision IS NULL;
CREATE INDEX IF NOT EXISTS policy_enrollment_device ON policy_enrollment(device_guid, enrolled_at);

CREATE TABLE IF NOT EXISTS policy_ticket (
    token_hash blob PRIMARY KEY NOT NULL CHECK(length(token_hash) = 32),
    device_guid text NOT NULL REFERENCES policy_device(guid),
    public_key blob NOT NULL CHECK(length(public_key) = 32),
    authority text NOT NULL,
    signer_sha256 text NOT NULL,
    expires_at integer NOT NULL,
    enrollment_id text REFERENCES policy_enrollment(id)
) WITHOUT ROWID;
CREATE UNIQUE INDEX IF NOT EXISTS policy_ticket_device ON policy_ticket(device_guid);

CREATE TABLE IF NOT EXISTS policy_spent_challenge (
    nonce text PRIMARY KEY NOT NULL,
    expires_at integer NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS policy_spent_challenge_expiry ON policy_spent_challenge(expires_at);
