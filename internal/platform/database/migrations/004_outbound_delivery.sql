ALTER TABLE messages
    DROP CONSTRAINT messages_direction_check;

ALTER TABLE messages
    ADD CONSTRAINT messages_direction_check
    CHECK (direction IN ('inbound', 'outbound', 'system'));

ALTER TABLE messages
    ADD COLUMN submitted_by_account_id UUID REFERENCES accounts(id) ON DELETE SET NULL,
    ADD COLUMN sender_address_id UUID REFERENCES addresses(id) ON DELETE SET NULL,
    ADD COLUMN reply_to_header TEXT NOT NULL DEFAULT '';

ALTER TABLE mailbox_messages
    DROP CONSTRAINT mailbox_messages_account_id_message_id_key;

ALTER TABLE mailbox_messages
    ADD CONSTRAINT mailbox_messages_account_message_folder_key
    UNIQUE (account_id, message_id, folder);

ALTER TABLE mailbox_messages
    ALTER COLUMN envelope_recipient DROP NOT NULL;

ALTER TABLE mailbox_messages
    DROP CONSTRAINT mailbox_messages_envelope_recipient_check;

ALTER TABLE mailbox_messages
    ADD CONSTRAINT mailbox_messages_envelope_recipient_check
    CHECK (envelope_recipient IS NULL OR char_length(envelope_recipient) BETWEEN 1 AND 998),
    ADD COLUMN sender_address_id UUID REFERENCES addresses(id) ON DELETE SET NULL;

CREATE TABLE delivery_jobs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    message_id UUID NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    recipient TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'processing', 'deferred', 'delivered', 'failed')),
    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    locked_by TEXT,
    lease_expires_at TIMESTAMPTZ,
    last_smtp_code INTEGER CHECK (last_smtp_code IS NULL OR last_smtp_code BETWEEN 100 AND 599),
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
    ON delivery_jobs (next_attempt_at, created_at)
    WHERE status IN ('pending', 'deferred');

CREATE INDEX delivery_jobs_expired_lease_idx
    ON delivery_jobs (lease_expires_at)
    WHERE status = 'processing';

CREATE INDEX delivery_jobs_message_id_idx
    ON delivery_jobs (message_id);

CREATE TABLE delivery_attempts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    job_id UUID NOT NULL REFERENCES delivery_jobs(id) ON DELETE CASCADE,
    attempt_number INTEGER NOT NULL CHECK (attempt_number > 0),
    outcome TEXT NOT NULL CHECK (outcome IN ('delivered', 'temporary_failure', 'permanent_failure')),
    remote_host TEXT NOT NULL DEFAULT '',
    smtp_code INTEGER CHECK (smtp_code IS NULL OR smtp_code BETWEEN 100 AND 599),
    response TEXT NOT NULL DEFAULT '',
    error_text TEXT NOT NULL DEFAULT '',
    finished_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    UNIQUE (job_id, attempt_number)
);

CREATE INDEX delivery_attempts_job_id_idx
    ON delivery_attempts (job_id, attempt_number DESC);

CREATE INDEX messages_submitted_by_account_idx
    ON messages (submitted_by_account_id, sent_at DESC)
    WHERE direction = 'outbound';
