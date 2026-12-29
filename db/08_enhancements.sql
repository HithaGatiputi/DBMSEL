-- =====================================================================
-- 08_enhancements.sql : explainable ML, analyst feedback loop,
--                       four-eyes containment approvals, enhanced v_alerts
-- Idempotent so it can be run on fresh or existing databases.
-- =====================================================================

-- 1. Explainable ML top-k feature contributions stored per event
ALTER TABLE security_events
    ADD COLUMN IF NOT EXISTS ml_explanation JSONB;

-- 2. Analyst feedback loop (False Positive / True Positive labels)
CREATE TABLE IF NOT EXISTS analyst_feedback (
    feedback_id  BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    incident_id  INT NOT NULL REFERENCES incidents(incident_id),
    event_id     BIGINT NOT NULL REFERENCES security_events(event_id),
    label        VARCHAR(20) NOT NULL CHECK (label IN ('false_positive','true_positive')),
    analyst_id   INT NOT NULL REFERENCES users(user_id),
    notes        TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (incident_id, event_id)
);
CREATE INDEX IF NOT EXISTS idx_analyst_feedback_label ON analyst_feedback (label);

-- 3. Four-Eyes (Maker-Checker) approval queue for high-impact containment
--    DB CHECK guarantees the maker can never approve/reject their own request.
CREATE TABLE IF NOT EXISTS containment_approvals (
    approval_id       INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    incident_id       INT NOT NULL REFERENCES incidents(incident_id),
    entity_type       VARCHAR(10) NOT NULL CHECK (entity_type IN ('ip','user')),
    entity_value      VARCHAR(64) NOT NULL,
    reason            TEXT NOT NULL,
    requested_by      INT NOT NULL REFERENCES users(user_id),
    requested_at      TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    status            VARCHAR(20) NOT NULL DEFAULT 'pending'
                      CHECK (status IN ('pending','approved','rejected')),
    decided_by        INT REFERENCES users(user_id),
    decided_at        TIMESTAMPTZ,
    decision_notes    TEXT,
    executed_block_id INT REFERENCES blocked_entities(block_id),
    CHECK (decided_by IS NULL OR decided_by <> requested_by)
);
CREATE INDEX IF NOT EXISTS idx_containment_approvals_status ON containment_approvals (status);

-- 4. Update v_alerts to expose anomaly_score and ml_explanation
CREATE OR REPLACE VIEW v_alerts AS
SELECT a.alert_id, a.created_at, a.alert_type, a.rule_matched, a.risk_impact,
       fn_severity_label(a.risk_impact) AS severity,
       e.event_id, e.event_category, u.username, d.hostname, e.source_ip, ie.incident_id,
       e.anomaly_score, e.ml_explanation
  FROM system_alerts a
  JOIN security_events e ON e.event_id = a.event_id
  LEFT JOIN users u ON u.user_id = e.user_id
  JOIN devices d ON d.device_id = e.device_id
  LEFT JOIN incident_events ie ON ie.event_id = e.event_id;

-- 5. Grants for least-privilege roles (if roles already exist)
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dbmsel_app') THEN
        GRANT SELECT, INSERT, UPDATE ON analyst_feedback, containment_approvals TO dbmsel_app;
        GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO dbmsel_app;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dbmsel_ro') THEN
        GRANT SELECT ON v_alerts, analyst_feedback, containment_approvals TO dbmsel_ro;
    END IF;
END $$;
