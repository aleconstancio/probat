-- Probat Durable Decision, Evidence, Claim, Artifact & Append-Only Hash-Chained Ledger Schema

CREATE OR REPLACE FUNCTION current_org_id() RETURNS TEXT AS $$
    SELECT COALESCE(
        NULLIF(current_setting('app.current_tenant', true), ''),
        NULLIF(current_setting('app.current_organization', true), '')
    );
$$ LANGUAGE SQL STABLE;

CREATE TABLE IF NOT EXISTS work_ledger (
    tenant_id      TEXT NOT NULL CHECK (tenant_id <> ''),
    work_id        TEXT NOT NULL CHECK (work_id <> ''),
    seq            BIGINT NOT NULL,
    prev_hash      TEXT NOT NULL DEFAULT '',
    hash           TEXT NOT NULL,
    signature      TEXT NOT NULL DEFAULT '',
    key_id         TEXT NOT NULL DEFAULT '',
    kind           TEXT NOT NULL,
    decision_id    TEXT NOT NULL DEFAULT '',
    artifact_id    TEXT NOT NULL DEFAULT '',
    challenge_hash TEXT NOT NULL DEFAULT '',
    payload_ref    TEXT NOT NULL DEFAULT '',
    actor_id       TEXT NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, work_id, seq)
);

CREATE OR REPLACE FUNCTION work_ledger_immutable() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'work_ledger is append-only and immutable';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_work_ledger_immutable ON work_ledger;
CREATE TRIGGER trg_work_ledger_immutable
    BEFORE UPDATE OR DELETE ON work_ledger
    FOR EACH ROW EXECUTE FUNCTION work_ledger_immutable();

CREATE TABLE IF NOT EXISTS probat_works (
    tenant_id  TEXT NOT NULL CHECK (tenant_id <> ''),
    id         TEXT NOT NULL,
    space_id   TEXT NOT NULL DEFAULT '',
    actor_id   TEXT NOT NULL DEFAULT '',
    title      TEXT NOT NULL DEFAULT '',
    status     TEXT NOT NULL DEFAULT 'open',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE IF NOT EXISTS probat_evidences (
    tenant_id      TEXT NOT NULL CHECK (tenant_id <> ''),
    id             TEXT NOT NULL,
    space_id       TEXT NOT NULL DEFAULT '',
    actor_id       TEXT NOT NULL DEFAULT '',
    source_uri     TEXT NOT NULL,
    content_sha256 TEXT NOT NULL,
    raw_content    TEXT NOT NULL DEFAULT '',
    trust_level    SMALLINT NOT NULL,
    authority      JSONB,
    captured_at    TIMESTAMPTZ NOT NULL,
    revoked_by     TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE IF NOT EXISTS probat_claims (
    tenant_id      TEXT NOT NULL CHECK (tenant_id <> ''),
    id             TEXT NOT NULL,
    evidence_id    TEXT NOT NULL,
    text           TEXT NOT NULL,
    verbatim_quote TEXT NOT NULL,
    byte_start     INTEGER NOT NULL DEFAULT 0,
    byte_end       INTEGER NOT NULL DEFAULT 0,
    trust_level    SMALLINT NOT NULL,
    authority      JSONB,
    valid_from     TIMESTAMPTZ,
    valid_until    TIMESTAMPTZ,
    status         TEXT NOT NULL DEFAULT 'active',
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, evidence_id) REFERENCES probat_evidences (tenant_id, id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS probat_artifacts (
    tenant_id      TEXT NOT NULL CHECK (tenant_id <> ''),
    work_id        TEXT NOT NULL,
    id             TEXT NOT NULL,
    name           TEXT NOT NULL,
    media_type     TEXT NOT NULL,
    version        INTEGER NOT NULL,
    content_sha256 TEXT NOT NULL,
    size_bytes     BIGINT NOT NULL,
    trust_level    SMALLINT NOT NULL,
    status         TEXT NOT NULL,
    source_ids     JSONB NOT NULL DEFAULT '[]',
    subject_id     TEXT NOT NULL DEFAULT '',
    sealed_tokens  BYTEA,
    created_at     TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE IF NOT EXISTS probat_subject_keys (
    tenant_id   TEXT NOT NULL CHECK (tenant_id <> ''),
    subject_id  TEXT NOT NULL CHECK (subject_id <> ''),
    wrapped_dek BYTEA NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, subject_id)
);

CREATE INDEX IF NOT EXISTS idx_probat_artifacts_work
    ON probat_artifacts (tenant_id, work_id, name, version DESC);

CREATE TABLE IF NOT EXISTS probat_proposals (
    tenant_id  TEXT NOT NULL CHECK (tenant_id <> ''),
    id         TEXT NOT NULL,
    work_id    TEXT NOT NULL,
    actor_id   TEXT NOT NULL DEFAULT '',
    action     TEXT NOT NULL,
    payload    JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE IF NOT EXISTS probat_decisions (
    tenant_id      TEXT NOT NULL CHECK (tenant_id <> ''),
    id             TEXT NOT NULL,
    work_id        TEXT NOT NULL,
    proposal_id    TEXT NOT NULL,
    status         TEXT NOT NULL,
    challenge_hash TEXT NOT NULL,
    payload        JSONB NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL,
    updated_at     TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

CREATE INDEX IF NOT EXISTS idx_probat_decisions_work
    ON probat_decisions (tenant_id, work_id, status, updated_at DESC);

-- Fail-closed tenant Row-Level Security on every Probat table.
DO $$
DECLARE
    tbl TEXT;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'work_ledger',
        'probat_works',
        'probat_evidences',
        'probat_claims',
        'probat_artifacts',
        'probat_subject_keys',
        'probat_proposals',
        'probat_decisions'
    ]
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', tbl);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', tbl);
        EXECUTE format('DROP POLICY IF EXISTS %I_tenant_isolation ON %I', tbl, tbl);
        EXECUTE format(
            'CREATE POLICY %I_tenant_isolation ON %I USING (tenant_id = current_org_id()) WITH CHECK (tenant_id = current_org_id())',
            tbl, tbl
        );
    END LOOP;
END $$;
