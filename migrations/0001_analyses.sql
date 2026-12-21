-- Saved analysis reports. The submitted policy itself is never stored.
CREATE TABLE analyses (
    -- 128 random bits in hexadecimal. Knowing the identifier grants access to the report.
    id text PRIMARY KEY CHECK (id ~ '^[0-9a-f]{32}$'),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    engine_version text NOT NULL,
    report jsonb NOT NULL CHECK (jsonb_typeof(report) = 'object'),
    CHECK (expires_at > created_at)
);

CREATE INDEX analyses_expires_at_idx ON analyses (expires_at);

GRANT SELECT, INSERT, DELETE ON analyses TO configguard_app;
