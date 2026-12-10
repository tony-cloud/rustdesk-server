CREATE TABLE IF NOT EXISTS policy_template (
    id text PRIMARY KEY NOT NULL,
    name text NOT NULL UNIQUE,
    description text NOT NULL DEFAULT '',
    is_default integer NOT NULL DEFAULT 0 CHECK(is_default IN (0, 1)),
    created_at integer NOT NULL DEFAULT(unixepoch()),
    updated_at integer NOT NULL DEFAULT(unixepoch())
);
CREATE UNIQUE INDEX IF NOT EXISTS policy_template_single_default
    ON policy_template(is_default) WHERE is_default = 1;

INSERT INTO policy_template (id, name, description, is_default)
SELECT
    '00000000-0000-4000-8000-000000000001',
    'Default',
    'Default configuration template applied to managed clients without a specific template assignment.',
    1
WHERE NOT EXISTS (SELECT 1 FROM policy_template);

CREATE TABLE IF NOT EXISTS policy_device_template (
    device_guid text PRIMARY KEY NOT NULL REFERENCES policy_device(guid) ON DELETE CASCADE,
    template_id text NOT NULL REFERENCES policy_template(id) ON DELETE CASCADE
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS policy_device_template_id ON policy_device_template(template_id);

CREATE TABLE policy_scope_v2 (
    kind text NOT NULL CHECK(kind IN ('global', 'template', 'group', 'device')),
    id text NOT NULL,
    rules text NOT NULL CHECK(json_valid(rules)),
    PRIMARY KEY (kind, id)
) WITHOUT ROWID;
INSERT INTO policy_scope_v2 (kind, id, rules) SELECT kind, id, rules FROM policy_scope;
DROP TABLE policy_scope;
ALTER TABLE policy_scope_v2 RENAME TO policy_scope;
