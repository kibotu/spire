-- What the agent now reports: pending updates, listening ports and the last boot.
CREATE TABLE {p}update_status (
    device_id INT UNSIGNED NOT NULL,
    manager VARCHAR(20) NOT NULL DEFAULT '',
    index_at DATETIME NULL,
    last_upgrade_at DATETIME NULL,
    last_full_upgrade_at DATETIME NULL,
    reboot_required TINYINT(1) NOT NULL DEFAULT 0,
    observed_at DATETIME NOT NULL,
    PRIMARY KEY (device_id),
    CONSTRAINT fk_update_status_device FOREIGN KEY (device_id) REFERENCES {p}devices (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE {p}pending_updates (
    device_id INT UNSIGNED NOT NULL,
    package_name VARCHAR(120) NOT NULL,
    installed VARCHAR(40) NOT NULL DEFAULT '',
    available VARCHAR(40) NOT NULL DEFAULT '',
    security TINYINT(1) NOT NULL DEFAULT 0,
    first_seen_at DATETIME NOT NULL,
    PRIMARY KEY (device_id, package_name),
    CONSTRAINT fk_pending_updates_device FOREIGN KEY (device_id) REFERENCES {p}devices (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- A listener without approved_at is one nobody has vouched for yet.
CREATE TABLE {p}listeners (
    device_id INT UNSIGNED NOT NULL,
    proto ENUM('tcp','udp') NOT NULL,
    port SMALLINT UNSIGNED NOT NULL,
    process VARCHAR(60) NOT NULL,
    first_seen_at DATETIME NOT NULL,
    last_seen_at DATETIME NOT NULL,
    approved_at DATETIME NULL,
    PRIMARY KEY (device_id, proto, port, process),
    CONSTRAINT fk_listeners_device FOREIGN KEY (device_id) REFERENCES {p}devices (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

ALTER TABLE {p}devices ADD COLUMN booted_at DATETIME NULL AFTER boot_id;

-- Who and from where, indexed: the alert rules ask "seen before?" every minute.
ALTER TABLE {p}security_events
    ADD COLUMN actor VARCHAR(80) AS (LEFT(JSON_VALUE(payload, '$.user'), 80)) STORED,
    ADD COLUMN src_ip VARCHAR(45) AS (LEFT(JSON_VALUE(payload, '$.src_ip'), 45)) STORED,
    ADD KEY idx_device_type_src (device_id, event_type, src_ip, observed_at),
    ADD KEY idx_device_type_actor (device_id, event_type, actor, observed_at),
    ADD KEY idx_received (received_at);

ALTER TABLE {p}service_checks ADD KEY idx_received (received_at);

-- One row per finding, not one per finding and scan: "first seen" keeps its
-- meaning, and a daily scan no longer adds thousands of rows a day.
UPDATE {p}trivy_findings f
JOIN (SELECT MAX(id) AS keep_id, MIN(first_seen_at) AS first_seen
      FROM {p}trivy_findings GROUP BY device_id, target, vulnerability_id, package_name) k ON k.keep_id = f.id
SET f.first_seen_at = k.first_seen;

DELETE f FROM {p}trivy_findings f
LEFT JOIN (SELECT MAX(id) AS keep_id
           FROM {p}trivy_findings GROUP BY device_id, target, vulnerability_id, package_name) k ON k.keep_id = f.id
WHERE k.keep_id IS NULL;

ALTER TABLE {p}trivy_findings
    ADD KEY idx_scan (scan_id),
    DROP KEY uq_scan_vuln_package,
    ADD UNIQUE KEY uq_finding (device_id, target, vulnerability_id, package_name);

-- Security alerts are closed by a person, and that is worth remembering.
ALTER TABLE {p}alerts ADD COLUMN acknowledged_at DATETIME NULL AFTER resolved_at;

-- 'now' mails at once, 'digest' waits for the daily summary. The cooldown is the
-- shortest time between two mails of one rule about one device.
ALTER TABLE {p}alert_rules
    ADD COLUMN notify ENUM('now','digest') NOT NULL DEFAULT 'now' AFTER severity,
    MODIFY cooldown_seconds INT UNSIGNED NOT NULL DEFAULT 0;

UPDATE {p}alert_rules SET cooldown_seconds = 0;
UPDATE {p}alert_rules SET cooldown_seconds = 86400 WHERE name = 'ssh_brute_force';
UPDATE {p}alert_rules SET notify = 'digest' WHERE name IN ('cpu_high', 'temperature_high');

INSERT INTO {p}alert_rules (name, severity, notify) VALUES
    ('login_after_failures', 'critical', 'now'),
    ('new_sudo_user', 'critical', 'now'),
    ('sudo_denied', 'critical', 'now'),
    ('account_change', 'critical', 'now'),
    ('forged_log', 'critical', 'now'),
    ('unexpected_listener', 'warning', 'now'),
    ('evidence_gap', 'warning', 'digest');

-- One alert per vulnerable package was a flood. Pending updates replaced it: one
-- action item per device that says what to install.
UPDATE {p}alerts SET status = 'resolved', resolved_at = NOW()
WHERE status = 'open'
  AND rule_id IN (SELECT id FROM {p}alert_rules WHERE name IN ('critical_vulnerability', 'high_vulnerability'));
UPDATE {p}alert_rules SET enabled = 0 WHERE name IN ('critical_vulnerability', 'high_vulnerability');

-- When each background job last ran, so concurrent requests cannot run it twice.
CREATE TABLE {p}jobs (
    name VARCHAR(40) NOT NULL,
    ran_at DATETIME NOT NULL DEFAULT '2000-01-01 00:00:00',
    PRIMARY KEY (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT INTO {p}jobs (name) VALUES ('evaluate'), ('digest'), ('expire');
