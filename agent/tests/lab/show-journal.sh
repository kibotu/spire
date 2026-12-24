#!/usr/bin/env bash
# The journal lines the agent cares about, with the metadata that proves who
# wrote them. Handy when a distribution changes its wording.
journalctl -b -o json --no-pager | jq -c '
  select((.MESSAGE | type) == "string")
  | select((.SYSLOG_IDENTIFIER // "") | test("^(sshd.*|sudo|su|useradd|usermod|userdel|groupadd|gpasswd|passwd|chpasswd|logger|systemd-logind|systemd|sh)$"))
  | select(.MESSAGE | test("Accepted|Failed|Invalid|TTY|COMMAND|incorrect|NOT in|new user|group|password|session|delete|\\(to |disk ate|broken"; "i"))
  | { id: .SYSLOG_IDENTIFIER, uid: ._UID, exe: ._EXE, unit: .UNIT, session: ._SYSTEMD_SESSION, message: .MESSAGE }'
