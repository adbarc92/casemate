CREATE TABLE IF NOT EXISTS secrets (
    tenant TEXT NOT NULL,
    vault TEXT NOT NULL,
    name TEXT NOT NULL,
    version INTEGER NOT NULL,
    ciphertext TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    allowed_targets_json TEXT NOT NULL,
    destination_pin_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    rotated_at TEXT NOT NULL,
    PRIMARY KEY (tenant, vault, name)
);

CREATE TABLE IF NOT EXISTS tokens (
    token_id TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL,
    role TEXT NOT NULL,
    tenant TEXT NOT NULL,
    vault TEXT NOT NULL,
    allowed_actions_json TEXT NOT NULL,
    allowed_targets_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS consumed_jti (
    jti TEXT PRIMARY KEY,
    tenant TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    consumed_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    tenant TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    secret_names_json TEXT NOT NULL,
    secret_fingerprints_json TEXT NOT NULL,
    jti TEXT,
    outcome TEXT NOT NULL,
    detail TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS killswitch_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    seq INTEGER NOT NULL,
    signed_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS canary_revocations (
    lease_fingerprint_hex TEXT PRIMARY KEY,
    lease_id TEXT,
    reason TEXT NOT NULL,
    tripped_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS lease_usage_totals (
    lease_id TEXT NOT NULL,
    operation TEXT NOT NULL,
    total_calls INTEGER NOT NULL,
    total_spend_cents INTEGER NOT NULL,
    max_used_at_ms INTEGER NOT NULL,
    PRIMARY KEY (lease_id, operation)
);

CREATE TABLE IF NOT EXISTS lease_usage_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    lease_id TEXT NOT NULL,
    operation TEXT NOT NULL,
    resource TEXT NOT NULL,
    spend_cents INTEGER NOT NULL,
    used_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS consumed_jti_expiry ON consumed_jti(expires_at);
CREATE INDEX IF NOT EXISTS tokens_by_tenant ON tokens(tenant, token_id);
CREATE INDEX IF NOT EXISTS audit_by_tenant ON audit_log(tenant, id);
CREATE INDEX IF NOT EXISTS lease_usage_by_lease_op ON lease_usage_events(lease_id, operation, used_at_ms);
