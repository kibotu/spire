-- When the daily update job last finished cleanly. The agent reads it from the
-- journal's last "Finished" line for apt-daily-upgrade.service, because systemd
-- forgets a successfully finished unit and the journal does not.
ALTER TABLE {p}update_status ADD COLUMN last_run_at DATETIME NULL AFTER last_full_upgrade_at;
