-- Metric samples and hourly rollups, plus the software and container inventory (last-known state).
CREATE TABLE {p}metric_samples (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    device_id INT UNSIGNED NOT NULL,
    metric_name VARCHAR(64) NOT NULL,
    value DECIMAL(18,4) NOT NULL,
    observed_at DATETIME NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_device_metric_observed (device_id, metric_name, observed_at),
    KEY idx_observed (observed_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE {p}metric_rollups (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    device_id INT UNSIGNED NOT NULL,
    metric_name VARCHAR(64) NOT NULL,
    bucket DATETIME NOT NULL,
    avg_value DECIMAL(18,4) NOT NULL,
    min_value DECIMAL(18,4) NOT NULL,
    max_value DECIMAL(18,4) NOT NULL,
    samples INT UNSIGNED NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_device_metric_bucket (device_id, metric_name, bucket)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Last-known version per device+package; a floating tag never identifies a running image, digests live in container_inventory.
CREATE TABLE {p}software_inventory (
    id INT UNSIGNED NOT NULL AUTO_INCREMENT,
    device_id INT UNSIGNED NOT NULL,
    package_name VARCHAR(80) NOT NULL,
    version VARCHAR(40) NOT NULL DEFAULT '',
    architecture VARCHAR(20) NOT NULL DEFAULT '',
    source VARCHAR(30) NOT NULL DEFAULT 'dpkg',
    collected_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uq_device_package (device_id, package_name),
    CONSTRAINT fk_software_device FOREIGN KEY (device_id) REFERENCES {p}devices (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE {p}container_inventory (
    id INT UNSIGNED NOT NULL AUTO_INCREMENT,
    device_id INT UNSIGNED NOT NULL,
    container_id VARCHAR(64) NOT NULL,
    name VARCHAR(120) NOT NULL DEFAULT '',
    image VARCHAR(160) NOT NULL DEFAULT '',
    tag VARCHAR(80) NOT NULL DEFAULT '',
    digest VARCHAR(80) NOT NULL DEFAULT '',
    state ENUM('created','running','paused','restarting','exited','dead') NOT NULL DEFAULT 'exited',
    health ENUM('starting','healthy','unhealthy') NULL,
    restart_count INT UNSIGNED NOT NULL DEFAULT 0,
    observed_at DATETIME NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_device_container (device_id, container_id),
    CONSTRAINT fk_container_device FOREIGN KEY (device_id) REFERENCES {p}devices (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;