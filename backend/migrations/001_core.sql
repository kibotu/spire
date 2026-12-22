-- Devices, their credentials, portal sessions, rate-limit counters and the audit trail.
CREATE TABLE {p}devices (
    id INT UNSIGNED NOT NULL AUTO_INCREMENT,
    device_key VARCHAR(80) NOT NULL,
    name VARCHAR(80) NOT NULL,
    role VARCHAR(40) NOT NULL DEFAULT '',
    hostname VARCHAR(120) NOT NULL DEFAULT '',
    os VARCHAR(40) NOT NULL DEFAULT '',
    os_version VARCHAR(40) NOT NULL DEFAULT '',
    kernel VARCHAR(40) NOT NULL DEFAULT '',
    architecture VARCHAR(20) NOT NULL DEFAULT '',
    boot_id VARCHAR(64) NOT NULL DEFAULT '',
    agent_version VARCHAR(20) NOT NULL DEFAULT '',
    tags JSON NOT NULL,
    notes TEXT NULL,
    enabled TINYINT(1) NOT NULL DEFAULT 1,
    first_seen_at DATETIME NULL,
    last_seen_at DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uq_device_key (device_key),
    KEY idx_last_seen (last_seen_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- One credential per device; only the SHA-256 of the token is stored (spec section 6).
CREATE TABLE {p}device_credentials (
    id INT UNSIGNED NOT NULL AUTO_INCREMENT,
    device_id INT UNSIGNED NOT NULL,
    token_hash CHAR(64) NOT NULL,
    label VARCHAR(60) NOT NULL DEFAULT '',
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    rotated_at DATETIME NULL,
    revoked_at DATETIME NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_token_hash (token_hash),
    KEY idx_device (device_id),
    CONSTRAINT fk_credentials_device FOREIGN KEY (device_id) REFERENCES {p}devices (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE {p}sessions (
    id INT UNSIGNED NOT NULL AUTO_INCREMENT,
    token_hash CHAR(64) NOT NULL,
    user_agent VARCHAR(160) NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen_at DATETIME NULL,
    expires_at DATETIME NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_token (token_hash),
    KEY idx_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Fixed one-minute windows; the hourly limit sums the last 60 (same recipe as the reference project).
CREATE TABLE {p}rate_limits (
    bucket VARCHAR(120) NOT NULL,
    window INT UNSIGNED NOT NULL,
    hits INT UNSIGNED NOT NULL DEFAULT 0,
    PRIMARY KEY (bucket, window),
    KEY idx_window (window)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE {p}audit_log (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    actor VARCHAR(80) NOT NULL,
    action VARCHAR(60) NOT NULL,
    target VARCHAR(120) NOT NULL DEFAULT '',
    result VARCHAR(60) NOT NULL DEFAULT '',
    at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY idx_at (at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;