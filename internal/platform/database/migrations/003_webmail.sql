ALTER TABLE messages
    ADD COLUMN search_vector TSVECTOR
    GENERATED ALWAYS AS (
        to_tsvector(
            'simple',
            coalesce(from_header, '') || ' ' ||
            coalesce(subject, '') || ' ' ||
            coalesce(text_body, '')
        )
    ) STORED;

CREATE INDEX messages_search_vector_idx
    ON messages USING GIN (search_vector);

CREATE TABLE web_sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    token_hash BYTEA NOT NULL UNIQUE,
    user_agent TEXT NOT NULL DEFAULT '',
    remote_ip INET,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,

    CHECK (octet_length(token_hash) = 32),
    CHECK (expires_at > created_at),
    CHECK (char_length(user_agent) <= 512)
);

CREATE INDEX web_sessions_account_id_idx
    ON web_sessions (account_id);

CREATE INDEX web_sessions_expires_at_idx
    ON web_sessions (expires_at)
    WHERE revoked_at IS NULL;
