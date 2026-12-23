-- Trivy reports severity UNKNOWN for findings its database cannot classify (869 of
-- 11,566 on one real Pi, 2026-12-22). The portal shows them as-is instead of inventing a grade
-- (spec section 5.4); the four known levels keep their meaning.
ALTER TABLE {p}trivy_findings
    MODIFY severity ENUM('LOW','MEDIUM','HIGH','CRITICAL','UNKNOWN') NOT NULL;
