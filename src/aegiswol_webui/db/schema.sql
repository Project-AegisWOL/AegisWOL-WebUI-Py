BEGIN IMMEDIATE;

CREATE TABLE instance_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    email TEXT UNIQUE COLLATE NOCASE,
    display_name TEXT NOT NULL,
    avatar_url TEXT,
    password_hash TEXT,
    role TEXT NOT NULL CHECK (role IN ('admin', 'user')),
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    theme_preference TEXT NOT NULL DEFAULT 'system' CHECK (theme_preference IN ('system', 'light', 'dark')),
    locale_preference TEXT NOT NULL DEFAULT 'zh-CN' CHECK (locale_preference IN ('zh-CN', 'en-US')),
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    last_login_at_ms INTEGER
);

CREATE TABLE oauth_identities (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider TEXT NOT NULL,
    provider_user_id TEXT NOT NULL,
    provider_username TEXT NOT NULL,
    provider_email TEXT,
    avatar_url TEXT,
    created_at_ms INTEGER NOT NULL,
    last_used_at_ms INTEGER NOT NULL,
    UNIQUE (provider, provider_user_id)
);

CREATE INDEX idx_oauth_user_id ON oauth_identities (user_id);

CREATE TABLE sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    csrf_secret TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    user_agent TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    last_seen_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    revoked_at_ms INTEGER
);

CREATE INDEX idx_sessions_user_id ON sessions (user_id);

CREATE INDEX idx_sessions_expires ON sessions (expires_at_ms);

CREATE TABLE oauth_states (
    state_hash TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    code_verifier TEXT NOT NULL,
    intent TEXT NOT NULL CHECK (intent IN ('login', 'register', 'link')),
    user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
    invite_code TEXT,
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL
);

CREATE INDEX idx_oauth_states_expires ON oauth_states (expires_at_ms);

CREATE TABLE invite_codes (
    id TEXT PRIMARY KEY,
    code_hash TEXT NOT NULL UNIQUE,
    code_preview TEXT NOT NULL,
    created_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    max_uses INTEGER NOT NULL CHECK (max_uses >= 1),
    use_count INTEGER NOT NULL DEFAULT 0 CHECK (use_count >= 0),
    expires_at_ms INTEGER NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1)),
    created_at_ms INTEGER NOT NULL
);

CREATE TABLE aegis_servers (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    base_url TEXT NOT NULL,
    admin_token_enc BLOB,
    admin_token_key_id TEXT,
    admin_token_hint TEXT,
    superadmin_token_enc BLOB,
    superadmin_token_key_id TEXT,
    superadmin_token_hint TEXT,
    default_ttl_seconds INTEGER NOT NULL DEFAULT 60 CHECK (default_ttl_seconds BETWEEN 5 AND 300),
    tls_verify INTEGER NOT NULL DEFAULT 1 CHECK (tls_verify IN (0, 1)),
    is_default INTEGER NOT NULL DEFAULT 0 CHECK (is_default IN (0, 1)),
    last_health_status TEXT,
    last_checked_at_ms INTEGER,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    CHECK (admin_token_enc IS NOT NULL OR superadmin_token_enc IS NOT NULL),
    CHECK ((admin_token_enc IS NULL) = (admin_token_key_id IS NULL)),
    CHECK ((admin_token_enc IS NULL) = (admin_token_hint IS NULL)),
    CHECK ((superadmin_token_enc IS NULL) = (superadmin_token_key_id IS NULL)),
    CHECK ((superadmin_token_enc IS NULL) = (superadmin_token_hint IS NULL))
);

CREATE INDEX idx_servers_user_id ON aegis_servers (user_id);

CREATE TABLE devices (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    server_id TEXT NOT NULL REFERENCES aegis_servers(id) ON DELETE CASCADE,
    client_id TEXT NOT NULL,
    name TEXT NOT NULL,
    icon TEXT NOT NULL DEFAULT 'computer',
    mac TEXT NOT NULL,
    broadcast_ipv4 TEXT NOT NULL DEFAULT '255.255.255.255',
    port INTEGER NOT NULL DEFAULT 9 CHECK (port BETWEEN 1 AND 65535),
    ttl_seconds INTEGER CHECK (ttl_seconds IS NULL OR (ttl_seconds BETWEEN 5 AND 300)),
    group_name TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    is_favorite INTEGER NOT NULL DEFAULT 0 CHECK (is_favorite IN (0, 1)),
    sort_order INTEGER NOT NULL DEFAULT 0,
    last_woken_at_ms INTEGER,
    last_task_id TEXT,
    last_task_status TEXT,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE INDEX idx_devices_user_server ON devices (user_id, server_id);

CREATE INDEX idx_devices_user_group ON devices (user_id, group_name);

CREATE TABLE wake_history_cache (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    server_id TEXT NOT NULL REFERENCES aegis_servers(id) ON DELETE CASCADE,
    device_id TEXT REFERENCES devices(id) ON DELETE SET NULL,
    device_name TEXT NOT NULL DEFAULT '',
    task_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    client_id TEXT NOT NULL,
    mac TEXT NOT NULL,
    broadcast_ipv4 TEXT NOT NULL,
    port INTEGER NOT NULL,
    ttl_seconds INTEGER NOT NULL,
    last_known_status TEXT NOT NULL,
    last_failure_code TEXT,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE INDEX idx_history_user_created ON wake_history_cache (user_id, created_at_ms DESC);

CREATE INDEX idx_history_server_task ON wake_history_cache (server_id, task_id);

PRAGMA user_version = 2;
COMMIT;
