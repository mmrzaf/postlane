CREATE TABLE accounts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user'
        CHECK (role IN ('admin', 'user')),
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'disabled')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    CHECK (username = lower(username)),
    CHECK (char_length(username) BETWEEN 1 AND 64),
    CHECK (char_length(display_name) BETWEEN 1 AND 200),
    CHECK (char_length(password_hash) BETWEEN 20 AND 1024)
);

CREATE TABLE addresses (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    local_part TEXT NOT NULL UNIQUE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    CHECK (local_part = lower(local_part)),
    CHECK (char_length(local_part) BETWEEN 1 AND 64)
);

CREATE TABLE account_addresses (
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    address_id UUID NOT NULL REFERENCES addresses(id) ON DELETE CASCADE,
    can_receive BOOLEAN NOT NULL DEFAULT TRUE,
    can_send BOOLEAN NOT NULL DEFAULT TRUE,
    is_default_sender BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    PRIMARY KEY (account_id, address_id),
    CHECK (can_receive OR can_send),
    CHECK (NOT is_default_sender OR can_send)
);

CREATE UNIQUE INDEX account_addresses_one_default_sender
    ON account_addresses (account_id)
    WHERE is_default_sender;

CREATE INDEX account_addresses_address_id_idx
    ON account_addresses (address_id);

CREATE INDEX accounts_status_idx
    ON accounts (status);

CREATE INDEX addresses_enabled_idx
    ON addresses (enabled);
