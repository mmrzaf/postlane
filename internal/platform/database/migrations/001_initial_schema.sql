-- Postlane schema. This single file is the schema and is edited in place: the
-- installed database holds only disposable mail, so a release that changes this
-- file recreates the database instead of migrating it (deploy/README.md).

CREATE TABLE accounts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    -- Bumped when a password is set or reset and when MFA is enabled. Long-lived
    -- protocol sessions (SMTP) present the version they authenticated with, so
    -- these events end their authority. Hash upgrades do not bump it.
    credential_version BIGINT NOT NULL DEFAULT 0,
    role TEXT NOT NULL DEFAULT 'user'
        CHECK (role IN ('admin', 'user')),
    -- 'application' accounts are non-human senders for a business backend. They
    -- never log in to webmail, authenticate over SMTP with revocable credentials
    -- from app_credentials, and send at transactional priority.
    kind TEXT NOT NULL DEFAULT 'user'
        CHECK (kind IN ('user', 'application')),
    -- How long a message from an application account stays worth delivering.
    message_ttl_seconds INTEGER
        CHECK (message_ttl_seconds IS NULL OR message_ttl_seconds BETWEEN 30 AND 604800),
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'disabled')),
    -- IANA zone the webmail shows times in; empty means the server default.
    time_zone TEXT NOT NULL DEFAULT '',
    -- Plain text appended to new messages written in webmail.
    signature TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    CHECK (kind = 'application' OR message_ttl_seconds IS NULL),
    CHECK (char_length(time_zone) <= 64),
    CHECK (char_length(signature) <= 2000),
    CHECK (username = lower(username)),
    CHECK (char_length(username) BETWEEN 1 AND 64),
    CHECK (char_length(display_name) BETWEEN 1 AND 200),
    CHECK (char_length(password_hash) BETWEEN 20 AND 1024)
);

CREATE INDEX accounts_status_idx
    ON accounts (status);

CREATE TABLE app_credentials (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    -- Public lookup half of the credential token; the secret half is only stored
    -- as a SHA-256 digest (the secret is 192 random bits, so no slow hash is needed).
    key_id TEXT NOT NULL UNIQUE,
    label TEXT NOT NULL,
    secret_hash BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,

    CHECK (char_length(key_id) = 16),
    CHECK (char_length(label) BETWEEN 1 AND 100),
    CHECK (octet_length(secret_hash) = 32)
);

CREATE INDEX app_credentials_account_idx
    ON app_credentials (account_id, created_at);

CREATE TABLE addresses (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    local_part TEXT NOT NULL UNIQUE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    CHECK (local_part = lower(local_part)),
    CHECK (char_length(local_part) BETWEEN 1 AND 64)
);

CREATE INDEX addresses_enabled_idx
    ON addresses (enabled);

CREATE TABLE account_addresses (
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    address_id UUID NOT NULL REFERENCES addresses(id) ON DELETE CASCADE,
    can_receive BOOLEAN NOT NULL DEFAULT TRUE,
    can_send BOOLEAN NOT NULL DEFAULT TRUE,
    is_default_sender BOOLEAN NOT NULL DEFAULT FALSE,
    -- Name shown in From when this account sends from this address; empty
    -- means the account's display name.
    sender_name TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    PRIMARY KEY (account_id, address_id),
    CHECK (char_length(sender_name) <= 200),
    CHECK (can_receive OR can_send),
    CHECK (NOT is_default_sender OR can_send)
);

CREATE UNIQUE INDEX account_addresses_one_default_sender
    ON account_addresses (account_id)
    WHERE is_default_sender;

CREATE INDEX account_addresses_address_id_idx
    ON account_addresses (address_id);

CREATE TABLE account_mfa (
    account_id UUID PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    totp_secret_ciphertext BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    enabled_at TIMESTAMPTZ,
    -- Highest TOTP time step already accepted; a code is single-use (RFC 6238 5.2).
    last_used_step BIGINT NOT NULL DEFAULT 0,

    CHECK (octet_length(totp_secret_ciphertext) BETWEEN 32 AND 512)
);

CREATE INDEX account_mfa_enabled_idx
    ON account_mfa (enabled_at)
    WHERE enabled_at IS NOT NULL;

CREATE TABLE account_mfa_recovery_codes (
    account_id UUID NOT NULL REFERENCES account_mfa(account_id) ON DELETE CASCADE,
    code_hash BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    PRIMARY KEY (account_id, code_hash),
    CHECK (octet_length(code_hash) = 32)
);

CREATE TABLE messages (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    trace_id TEXT NOT NULL UNIQUE,
    direction TEXT NOT NULL
        CHECK (direction IN ('inbound', 'outbound', 'system')),
    internet_message_id TEXT,
    -- Threading (RFC 5322 3.6.4): bracketed msg-ids, References space-separated.
    in_reply_to TEXT NOT NULL DEFAULT '',
    references_header TEXT NOT NULL DEFAULT '',
    -- The msg-id that names this message's conversation: the first References
    -- entry, else the parent's key, else its own Message-ID. Empty when the
    -- message carries none of them.
    thread_key TEXT NOT NULL DEFAULT '',
    envelope_sender TEXT NOT NULL DEFAULT '',
    from_header TEXT NOT NULL DEFAULT '',
    reply_to_header TEXT NOT NULL DEFAULT '',
    subject TEXT NOT NULL DEFAULT '',
    text_body TEXT NOT NULL DEFAULT '',
    html_body TEXT NOT NULL DEFAULT '',
    -- Text derived from html_body when the message has no text part.
    derived_text TEXT NOT NULL DEFAULT '',
    raw_message BYTEA NOT NULL,
    transport_headers TEXT NOT NULL DEFAULT '',
    size_bytes BIGINT NOT NULL CHECK (size_bytes >= 0),
    storage_bytes BIGINT NOT NULL CHECK (storage_bytes >= 0),
    remote_ip INET,
    helo_name TEXT NOT NULL DEFAULT '',
    received_via_tls BOOLEAN NOT NULL DEFAULT FALSE,
    tls_version TEXT NOT NULL DEFAULT '',
    tls_cipher TEXT NOT NULL DEFAULT '',
    parse_error TEXT NOT NULL DEFAULT '',
    message_date TIMESTAMPTZ,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    sent_at TIMESTAMPTZ,
    submitted_by_account_id UUID REFERENCES accounts(id) ON DELETE SET NULL,
    sender_address_id UUID REFERENCES addresses(id) ON DELETE SET NULL,
    -- SHA-256 of what the client submitted (envelope + bytes, before signing). Lets a
    -- resubmission be told apart from a different message that reuses a Message-ID.
    submission_fingerprint BYTEA CHECK (submission_fingerprint IS NULL OR octet_length(submission_fingerprint) = 32),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- A tsvector holds at most 1 MiB of lexeme text and an insert past that
    -- fails. 250000 characters of at most 4 bytes each stay under it whatever
    -- the words are; search covers the first 250000 characters of a message.
    search_vector TSVECTOR
        GENERATED ALWAYS AS (
            to_tsvector(
                'simple',
                left(
                    coalesce(from_header, '') || ' ' ||
                    coalesce(subject, '') || ' ' ||
                    coalesce(text_body, '') || ' ' ||
                    coalesce(derived_text, ''),
                    250000
                )
            )
        ) STORED,

    CHECK (char_length(trace_id) BETWEEN 1 AND 128),
    CHECK (char_length(in_reply_to) <= 998),
    CHECK (char_length(references_header) <= 40000),
    CHECK (char_length(thread_key) <= 998),
    CHECK (octet_length(raw_message) = size_bytes)
);

CREATE INDEX messages_received_at_idx
    ON messages (received_at DESC);

-- A submitting account's Message-ID names one outbound message. A backend that
-- retries a submission after a timeout therefore cannot enqueue a duplicate.
-- The unique index below is only safe with a fingerprint: a backend that reuses
-- one Message-ID for different messages must get an error, not a silent "queued".
CREATE UNIQUE INDEX messages_outbound_message_id_key
    ON messages (submitted_by_account_id, internet_message_id)
    WHERE direction = 'outbound' AND internet_message_id IS NOT NULL;

CREATE INDEX messages_internet_message_id_idx
    ON messages (internet_message_id)
    WHERE internet_message_id IS NOT NULL;

CREATE INDEX messages_submitted_by_account_idx
    ON messages (submitted_by_account_id, sent_at DESC)
    WHERE direction = 'outbound';

CREATE INDEX messages_thread_key_idx
    ON messages (thread_key)
    WHERE thread_key <> '';

CREATE INDEX messages_search_vector_idx
    ON messages USING GIN (search_vector);

CREATE TABLE message_recipients (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    message_id UUID NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    recipient_type TEXT NOT NULL
        CHECK (recipient_type IN ('envelope', 'to', 'cc', 'bcc')),
    address TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    CHECK (char_length(address) BETWEEN 1 AND 998)
);

CREATE INDEX message_recipients_message_id_idx
    ON message_recipients (message_id);

CREATE INDEX message_recipients_address_idx
    ON message_recipients (address);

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

CREATE INDEX attachments_message_id_idx
    ON attachments (message_id);

CREATE TABLE mailbox_messages (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    message_id UUID NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    folder TEXT NOT NULL DEFAULT 'inbox'
        CHECK (folder IN ('inbox', 'sent', 'spam', 'trash', 'archive')),
    -- The folder this projection last left; Undo and Restore return it there.
    previous_folder TEXT
        CHECK (previous_folder IN ('inbox', 'sent', 'spam', 'trash', 'archive')),
    delivery_address_id UUID REFERENCES addresses(id) ON DELETE SET NULL,
    envelope_recipient TEXT,
    sender_address_id UUID REFERENCES addresses(id) ON DELETE SET NULL,
    is_read BOOLEAN NOT NULL DEFAULT FALSE,
    is_starred BOOLEAN NOT NULL DEFAULT FALSE,
    is_spam BOOLEAN NOT NULL DEFAULT FALSE,
    deleted_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT mailbox_messages_account_message_folder_key
        UNIQUE (account_id, message_id, folder),
    CHECK (
        envelope_recipient IS NULL OR
        char_length(envelope_recipient) BETWEEN 1 AND 998
    )
);

-- Serves the folder listing, which pages in (created_at, id) order.
CREATE INDEX mailbox_messages_account_folder_created_idx
    ON mailbox_messages (account_id, folder, created_at DESC, id DESC);

-- Serves the unread badges without reading read mail.
CREATE INDEX mailbox_messages_unread_idx
    ON mailbox_messages (account_id, folder)
    WHERE NOT is_read;

CREATE INDEX mailbox_messages_message_id_idx
    ON mailbox_messages (message_id);

CREATE INDEX mailbox_messages_trash_retention_idx
    ON mailbox_messages (deleted_at, id)
    WHERE folder = 'trash' AND deleted_at IS NOT NULL;

CREATE TABLE mailbox_usage (
    account_id UUID PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    logical_bytes BIGINT NOT NULL DEFAULT 0 CHECK (logical_bytes >= 0),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE mail_storage_usage (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    logical_bytes BIGINT NOT NULL DEFAULT 0 CHECK (logical_bytes >= 0),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Keep the installation-wide counter row present from first boot. Writers also
-- use INSERT ... ON CONFLICT defensively, so this remains safe if repaired.
INSERT INTO mail_storage_usage (singleton, logical_bytes)
VALUES (TRUE, 0);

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

CREATE INDEX web_sessions_revoked_at_idx
    ON web_sessions (revoked_at)
    WHERE revoked_at IS NOT NULL;

CREATE INDEX web_sessions_active_account_idx
    ON web_sessions (account_id, last_seen_at DESC, created_at DESC)
    WHERE revoked_at IS NULL;

CREATE TABLE delivery_jobs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    message_id UUID NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    recipient TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'processing', 'deferred', 'delivered', 'failed', 'expired')),
    -- 0 = transactional (application accounts), 1 = ordinary mail. Claimed first.
    priority SMALLINT NOT NULL DEFAULT 1 CHECK (priority IN (0, 1)),
    -- After this instant delivery is pointless; the job ends as 'expired' without a bounce.
    expires_at TIMESTAMPTZ,
    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    retry_generation INTEGER NOT NULL DEFAULT 0 CHECK (retry_generation >= 0),
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    locked_by TEXT,
    lease_expires_at TIMESTAMPTZ,
    last_smtp_code INTEGER
        CHECK (last_smtp_code IS NULL OR last_smtp_code BETWEEN 100 AND 599),
    last_error TEXT NOT NULL DEFAULT '',
    delivered_at TIMESTAMPTZ,
    failed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    UNIQUE (message_id, recipient),
    CHECK (char_length(recipient) BETWEEN 3 AND 998),
    CHECK (locked_by IS NULL OR char_length(locked_by) BETWEEN 1 AND 128)
);

CREATE INDEX delivery_jobs_due_idx
    ON delivery_jobs (priority, next_attempt_at, created_at)
    WHERE status IN ('pending', 'deferred');

CREATE INDEX delivery_jobs_expiry_idx
    ON delivery_jobs (expires_at)
    WHERE expires_at IS NOT NULL AND status IN ('pending', 'deferred');

CREATE INDEX delivery_jobs_expired_lease_idx
    ON delivery_jobs (lease_expires_at)
    WHERE status = 'processing';

CREATE INDEX delivery_jobs_message_id_idx
    ON delivery_jobs (message_id);

CREATE INDEX delivery_jobs_status_updated_idx
    ON delivery_jobs (status, updated_at DESC);

CREATE INDEX delivery_jobs_terminal_retention_idx
    ON delivery_jobs (COALESCE(delivered_at, failed_at, updated_at), id)
    WHERE status IN ('delivered', 'failed', 'expired');

CREATE TABLE delivery_attempts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    job_id UUID NOT NULL REFERENCES delivery_jobs(id) ON DELETE CASCADE,
    retry_generation INTEGER NOT NULL DEFAULT 0 CHECK (retry_generation >= 0),
    attempt_number INTEGER NOT NULL CHECK (attempt_number > 0),
    outcome TEXT NOT NULL
        CHECK (outcome IN ('delivered', 'temporary_failure', 'permanent_failure')),
    remote_host TEXT NOT NULL DEFAULT '',
    smtp_code INTEGER
        CHECK (smtp_code IS NULL OR smtp_code BETWEEN 100 AND 599),
    response TEXT NOT NULL DEFAULT '',
    error_text TEXT NOT NULL DEFAULT '',
    finished_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT delivery_attempts_job_generation_attempt_key
        UNIQUE (job_id, retry_generation, attempt_number)
);

CREATE INDEX delivery_attempts_job_id_idx
    ON delivery_attempts (job_id, attempt_number DESC);

CREATE INDEX delivery_attempts_job_generation_idx
    ON delivery_attempts (job_id, retry_generation DESC, attempt_number DESC);

CREATE TABLE message_security (
    message_id UUID PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
    verdict TEXT NOT NULL CHECK (verdict IN ('accept', 'spam')),
    spam_score INTEGER NOT NULL DEFAULT 0 CHECK (spam_score >= 0),
    spam_reasons TEXT[] NOT NULL DEFAULT '{}',
    dnsbl_hits TEXT[] NOT NULL DEFAULT '{}',

    spf_result TEXT NOT NULL DEFAULT 'none',
    spf_domain TEXT NOT NULL DEFAULT '',
    spf_identity TEXT NOT NULL DEFAULT '',
    spf_reason TEXT NOT NULL DEFAULT '',

    dkim_result TEXT NOT NULL DEFAULT 'none',

    dmarc_result TEXT NOT NULL DEFAULT 'none',
    dmarc_from_domain TEXT NOT NULL DEFAULT '',
    dmarc_policy_domain TEXT NOT NULL DEFAULT '',
    dmarc_organizational_domain TEXT NOT NULL DEFAULT '',
    dmarc_published_policy TEXT NOT NULL DEFAULT '',
    dmarc_policy TEXT NOT NULL DEFAULT '',
    dmarc_testing BOOLEAN NOT NULL DEFAULT FALSE,
    dmarc_psd TEXT NOT NULL DEFAULT '',
    dmarc_aligned_spf BOOLEAN NOT NULL DEFAULT FALSE,
    dmarc_aligned_dkim BOOLEAN NOT NULL DEFAULT FALSE,
    dmarc_reason TEXT NOT NULL DEFAULT '',

    authentication_results TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX message_security_verdict_score_idx
    ON message_security (verdict, spam_score DESC);

CREATE INDEX message_security_dmarc_result_idx
    ON message_security (dmarc_result);

CREATE TABLE message_dkim_results (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    message_id UUID NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    result TEXT NOT NULL,
    signing_domain TEXT NOT NULL DEFAULT '',
    identifier TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX message_dkim_results_message_idx
    ON message_dkim_results (message_id);

CREATE TABLE mta_sts_policies (
    policy_domain TEXT PRIMARY KEY,
    policy_id TEXT NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('enforce', 'testing', 'none')),
    mx_patterns TEXT[] NOT NULL DEFAULT '{}',
    fetched_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    CHECK (char_length(policy_domain) BETWEEN 1 AND 253),
    CHECK (char_length(policy_id) BETWEEN 1 AND 32),
    CHECK (expires_at >= fetched_at)
);

CREATE INDEX mta_sts_policies_expires_idx
    ON mta_sts_policies (expires_at);
