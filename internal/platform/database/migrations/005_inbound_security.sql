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

CREATE TABLE message_dkim_results (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    message_id UUID NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    result TEXT NOT NULL,
    signing_domain TEXT NOT NULL DEFAULT '',
    identifier TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX message_security_verdict_score_idx
    ON message_security (verdict, spam_score DESC);

CREATE INDEX message_security_dmarc_result_idx
    ON message_security (dmarc_result);

CREATE INDEX message_dkim_results_message_idx
    ON message_dkim_results (message_id);
