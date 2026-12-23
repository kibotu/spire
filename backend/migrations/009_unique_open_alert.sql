-- One open alert per rule, device and service. Cron and piggybacked evaluation
-- run concurrently; the generated key leaves resolved rows unconstrained (NULL).
-- Resolve any pre-existing duplicates first so the unique key can be added.
UPDATE {p}alerts a
JOIN {p}alerts b
  ON b.rule_id = a.rule_id
 AND b.device_id <=> a.device_id
 AND b.service_name = a.service_name
 AND b.status = 'open'
 AND b.id < a.id
SET a.status = 'resolved', a.resolved_at = NOW()
WHERE a.status = 'open';

ALTER TABLE {p}alerts
    ADD COLUMN open_key TINYINT UNSIGNED AS (IF(status = 'open', 1, NULL)) STORED,
    ADD UNIQUE KEY uq_alert_open (rule_id, device_id, service_name, open_key);
