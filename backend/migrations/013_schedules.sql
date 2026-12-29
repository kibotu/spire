-- What runs on a schedule, as the agent reports it hourly. One row per job per
-- device; each report replaces the list it carries, the way containers do. A
-- job that is not in the newest report is gone.
CREATE TABLE {p}schedules (
    device_id INT UNSIGNED NOT NULL,
    schedule_key VARCHAR(160) NOT NULL,
    kind ENUM('cron','anacron','timer','at','pm2') NOT NULL,
    source VARCHAR(160) NOT NULL DEFAULT '',
    schedule VARCHAR(80) NOT NULL DEFAULT '',
    command VARCHAR(500) NOT NULL DEFAULT '',
    run_as VARCHAR(60) NOT NULL DEFAULT '',
    next_run_at DATETIME NULL,
    last_run_at DATETIME NULL,
    last_result ENUM('ok','error') NULL,
    first_seen_at DATETIME NOT NULL,
    observed_at DATETIME NOT NULL,
    PRIMARY KEY (device_id, schedule_key),
    CONSTRAINT fk_schedules_device FOREIGN KEY (device_id) REFERENCES {p}devices (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- The portal computes "next run" for cron-style entries in the device's own
-- timezone, because only the device knows when its cron fires.
ALTER TABLE {p}devices ADD COLUMN timezone VARCHAR(64) NOT NULL DEFAULT 'UTC';