CREATE TABLE messages (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    trace_id TEXT NOT NULL UNIQUE,
    direction TEXT NOT NULL CHECK (direction IN ('inbound', 'outbound')),
    internet_message_id TEXT,
    envelope_sender TEXT NOT NULL DEFAULT '',
    from_header TEXT NOT NULL DEFAULT '',
    subject TEXT NOT NULL DEFAULT '',
    text_body TEXT NOT NULL DEFAULT '',
    html_body TEXT NOT NULL DEFAULT '',
    raw_message BYTEA NOT NULL,
    size_bytes BIGINT NOT NULL CHECK (size_bytes >= 0),
    remote_ip INET,
    helo_name TEXT NOT NULL DEFAULT '',
    received_via_tls BOOLEAN NOT NULL DEFAULT FALSE,
    tls_version TEXT NOT NULL DEFAULT '',
    tls_cipher TEXT NOT NULL DEFAULT '',
    parse_error TEXT NOT NULL DEFAULT '',
    message_date TIMESTAMPTZ,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    sent_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    CHECK (char_length(trace_id) BETWEEN 1 AND 128),
    CHECK (octet_length(raw_message) = size_bytes)
);

CREATE TABLE message_recipients (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    message_id UUID NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    recipient_type TEXT NOT NULL CHECK (recipient_type IN ('envelope', 'to', 'cc', 'bcc')),
    address TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    CHECK (char_length(address) BETWEEN 1 AND 998)
);

CREATE TABLE attachments (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    message_id UUID NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    filename TEXT NOT NULL DEFAULT '',
    content_type TEXT NOT NULL DEFAULT 'application/octet-stream',
    content_id TEXT NOT NULL DEFAULT '',
    disposition TEXT NOT NULL DEFAULT '',
    size_bytes BIGINT NOT NULL CHECK (size_bytes >= 0),
    content BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    CHECK (octet_length(content) = size_bytes)
);

CREATE TABLE mailbox_messages (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    message_id UUID NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    folder TEXT NOT NULL DEFAULT 'inbox'
        CHECK (folder IN ('inbox', 'sent', 'spam', 'trash', 'archive')),
    delivery_address_id UUID REFERENCES addresses(id) ON DELETE SET NULL,
    envelope_recipient TEXT NOT NULL,
    is_read BOOLEAN NOT NULL DEFAULT FALSE,
    is_starred BOOLEAN NOT NULL DEFAULT FALSE,
    is_spam BOOLEAN NOT NULL DEFAULT FALSE,
    deleted_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    UNIQUE (account_id, message_id),
    CHECK (char_length(envelope_recipient) BETWEEN 1 AND 998)
);

CREATE INDEX messages_received_at_idx
    ON messages (received_at DESC);

CREATE INDEX messages_internet_message_id_idx
    ON messages (internet_message_id)
    WHERE internet_message_id IS NOT NULL;

CREATE INDEX message_recipients_message_id_idx
    ON message_recipients (message_id);

CREATE INDEX message_recipients_address_idx
    ON message_recipients (address);

CREATE INDEX attachments_message_id_idx
    ON attachments (message_id);

CREATE INDEX mailbox_messages_account_folder_created_idx
    ON mailbox_messages (account_id, folder, created_at DESC);

CREATE INDEX mailbox_messages_message_id_idx
    ON mailbox_messages (message_id);
