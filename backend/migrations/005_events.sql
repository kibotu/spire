-- Security and network events. event_id is unique per device: queued replays cannot duplicate records.
-- network_events is reserved for the phase-5 router/Pi-hole relay; nothing ingests it yet.
CREATE TABLE {p}security_events (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    device_id INT UNSIGNED NOT NULL,
    event_id VARCHAR(64) NOT NULL,
    event_type VARCHAR(64) NOT NULL,
    severity ENUM('info','notice','warning','error','critical') NOT NULL DEFAULT 'info',
    source VARCHAR(40) NOT NULL DEFAULT '',
    payload JSON NULL,
    observed_at DATETIME NOT NULL,
    received_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uq_device_event (device_id, event_id),
    KEY idx_type_observed (event_type, observed_at),
    KEY idx_severity (severity, observed_at),
    KEY idx_device_observed (device_id, observed_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE {p}network_events (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    event_id VARCHAR(64) NOT NULL,
    device_id INT UNSIGNED NULL,
    src_ip VARCHAR(45) NOT NULL DEFAULT '',
    dst_ip VARCHAR(45) NOT NULL DEFAULT '',
    src_port INT UNSIGNED NULL,
    dst_port INT UNSIGNED NULL,
    protocol VARCHAR(10) NOT NULL DEFAULT '',
    action VARCHAR(20) NOT NULL DEFAULT '',
    collector VARCHAR(40) NOT NULL DEFAULT '',
    observed_at DATETIME NOT NULL,
    received_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uq_event (event_id),
    KEY idx_device_observed (device_id, observed_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;