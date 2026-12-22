-- Trivy scans and normalized findings. A finding resolves only through a successful comparable scan,
-- never because one scan failed or omitted the target (spec section 5.4).
CREATE TABLE {p}trivy_scans (
    id INT UNSIGNED NOT NULL AUTO_INCREMENT,
    device_id INT UNSIGNED NOT NULL,
    scan_id VARCHAR(64) NOT NULL,
    target VARCHAR(120) NOT NULL DEFAULT 'filesystem',
    scanner_version VARCHAR(30) NOT NULL DEFAULT '',
    db_version VARCHAR(30) NOT NULL DEFAULT '',
    status ENUM('ok','error','partial','skipped') NOT NULL DEFAULT 'ok',
    started_at DATETIME NOT NULL,
    finished_at DATETIME NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_device_scan (device_id, scan_id),
    KEY idx_device_started (device_id, started_at),
    CONSTRAINT fk_scan_device FOREIGN KEY (device_id) REFERENCES {p}devices (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE {p}trivy_findings (
    id INT UNSIGNED NOT NULL AUTO_INCREMENT,
    device_id INT UNSIGNED NOT NULL,
    target VARCHAR(120) NOT NULL DEFAULT 'filesystem',
    scan_id INT UNSIGNED NOT NULL,
    vulnerability_id VARCHAR(40) NOT NULL,
    aliases JSON NULL,
    package_name VARCHAR(80) NOT NULL,
    installed_version VARCHAR(40) NOT NULL DEFAULT '',
    fixed_version VARCHAR(40) NOT NULL DEFAULT '',
    severity ENUM('LOW','MEDIUM','HIGH','CRITICAL') NOT NULL,
    cvss DECIMAL(3,1) NULL,
    url VARCHAR(500) NULL,
    first_seen_at DATETIME NOT NULL,
    last_seen_at DATETIME NOT NULL,
    resolved_at DATETIME NULL,
    status ENUM('open','resolved') NOT NULL DEFAULT 'open',
    PRIMARY KEY (id),
    UNIQUE KEY uq_scan_vuln_package (scan_id, vulnerability_id, package_name),
    KEY idx_device_status (device_id, status),
    KEY idx_vuln_device (vulnerability_id, device_id),
    CONSTRAINT fk_findings_scan FOREIGN KEY (scan_id) REFERENCES {p}trivy_scans (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;