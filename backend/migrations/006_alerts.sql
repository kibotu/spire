-- Alert rules, the alerts they raise, and the delivery record for every notification attempt.
-- An alert record exists even if email delivery fails (spec section 10).
CREATE TABLE {p}alert_rules (
    id INT UNSIGNED NOT NULL AUTO_INCREMENT,
    name VARCHAR(60) NOT NULL,
    severity ENUM('info','warning','critical') NOT NULL DEFAULT 'warning',
    enabled TINYINT(1) NOT NULL DEFAULT 1,
    cooldown_seconds INT UNSIGNED NOT NULL DEFAULT 900,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uq_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE {p}alerts (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    rule_id INT UNSIGNED NOT NULL,
    device_id INT UNSIGNED NULL,
    service_name VARCHAR(60) NOT NULL DEFAULT '',
    status ENUM('open','resolved') NOT NULL DEFAULT 'open',
    detail VARCHAR(240) NOT NULL DEFAULT '',
    opened_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    resolved_at DATETIME NULL,
    PRIMARY KEY (id),
    KEY idx_rule_device (rule_id, device_id, status),
    KEY idx_status (status, opened_at),
    CONSTRAINT fk_alerts_rule FOREIGN KEY (rule_id) REFERENCES {p}alert_rules (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE {p}alert_deliveries (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    alert_id BIGINT UNSIGNED NOT NULL,
    channel VARCHAR(20) NOT NULL DEFAULT 'email',
    attempted_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    sent TINYINT(1) NOT NULL DEFAULT 0,
    result VARCHAR(60) NOT NULL DEFAULT '',
    PRIMARY KEY (id),
    KEY idx_alert (alert_id),
    CONSTRAINT fk_deliveries_alert FOREIGN KEY (alert_id) REFERENCES {p}alerts (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- The two rules the evaluator runs today; more arrive with phases 3-6.
INSERT INTO {p}alert_rules (name, severity) VALUES ('device_unreachable', 'critical'), ('service_down', 'warning');