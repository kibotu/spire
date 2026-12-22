<?php
declare(strict_types=1);

// Roll raw metric samples into hourly buckets (spec 5.2: keep samples 7 days, rollups 90).
// Cron: hourly. Usage: php bin/rollup-metrics.php

require dirname(__DIR__) . '/vendor/autoload.php';

$config = Spire\Config::load();
$db = new Spire\Db($config);

// Buckets younger than two hours are left to the next run; re-running never duplicates (unique key).
$inserted = $db->run(
    'INSERT INTO {p}metric_rollups (device_id, metric_name, bucket, avg_value, min_value, max_value, samples)
     SELECT device_id, metric_name, DATE_FORMAT(observed_at, \'%Y-%m-%d %H:00:00\'), AVG(value), MIN(value), MAX(value), COUNT(*)
     FROM {p}metric_samples
     WHERE observed_at < DATE_SUB(NOW(), INTERVAL 2 HOUR)
     GROUP BY device_id, metric_name, DATE_FORMAT(observed_at, \'%Y-%m-%d %H:00:00\')
     ON DUPLICATE KEY UPDATE avg_value = VALUES(avg_value), min_value = VALUES(min_value), max_value = VALUES(max_value), samples = VALUES(samples)'
);
echo "rollups written: $inserted\n";