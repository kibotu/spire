-- The remaining spec 10 rules (their logic ships in src/Alerts.php) and the
-- daily-digest guard: one row per day, so the digest fires at most once.
-- The rules that need a collector that does not exist yet (container health,
-- new accounts, listening ports, router events) are deliberately not here:
-- a rule over empty data would be a lie.
INSERT INTO {p}alert_rules (name, severity) VALUES
    ('ssh_brute_force', 'warning'),
    ('unknown_ssh_login', 'critical'),
    ('disk_space', 'warning'),
    ('cpu_high', 'warning'),
    ('temperature_high', 'warning'),
    ('critical_vulnerability', 'critical'),
    ('high_vulnerability', 'warning');

CREATE TABLE {p}digest_log (
    sent_on DATE NOT NULL,
    sent TINYINT(1) NOT NULL DEFAULT 0,
    open_alerts INT UNSIGNED NOT NULL DEFAULT 0,
    resolved_alerts INT UNSIGNED NOT NULL DEFAULT 0,
    open_findings INT UNSIGNED NOT NULL DEFAULT 0,
    PRIMARY KEY (sent_on)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
