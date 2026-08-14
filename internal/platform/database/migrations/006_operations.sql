ALTER TABLE delivery_jobs
    ADD COLUMN retry_generation INTEGER NOT NULL DEFAULT 0 CHECK (retry_generation >= 0);

ALTER TABLE delivery_attempts
    ADD COLUMN retry_generation INTEGER NOT NULL DEFAULT 0 CHECK (retry_generation >= 0);

ALTER TABLE delivery_attempts
    DROP CONSTRAINT delivery_attempts_job_id_attempt_number_key;

ALTER TABLE delivery_attempts
    ADD CONSTRAINT delivery_attempts_job_generation_attempt_key
    UNIQUE (job_id, retry_generation, attempt_number);

CREATE INDEX delivery_jobs_status_updated_idx
    ON delivery_jobs (status, updated_at DESC);

CREATE INDEX delivery_attempts_job_generation_idx
    ON delivery_attempts (job_id, retry_generation DESC, attempt_number DESC);
