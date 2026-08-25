-- Single-operator authentication. Passwords are Argon2id encoded strings and
-- only hashes of opaque session/CSRF tokens are retained.
CREATE TABLE operator_credentials (
    id text PRIMARY KEY DEFAULT 'operator' CHECK (id = 'operator'),
    actor text NOT NULL DEFAULT 'operator' CHECK (length(actor) BETWEEN 1 AND 128),
    password_hash text NOT NULL CHECK (password_hash LIKE '$argon2id$%' AND length(password_hash) <= 512),
    password_changed_at timestamptz NOT NULL DEFAULT now(),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE operator_sessions (
    id text PRIMARY KEY,
    token_hash text NOT NULL UNIQUE CHECK (token_hash ~ '^[0-9a-f]{64}$'),
    csrf_hash text NOT NULL CHECK (csrf_hash ~ '^[0-9a-f]{64}$'),
    actor text NOT NULL CHECK (length(actor) BETWEEN 1 AND 128),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    last_used_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz,
    user_agent_hash text NOT NULL DEFAULT '' CHECK (length(user_agent_hash) <= 64),
    CHECK (expires_at > created_at)
);
CREATE INDEX operator_sessions_active_idx ON operator_sessions (expires_at, last_used_at DESC) WHERE revoked_at IS NULL;
