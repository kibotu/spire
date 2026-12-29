# Spire agent

One bash script and three systemd timers. It tells Spire how a machine is doing, over
outgoing HTTPS. It opens no port and takes no orders.

## Install

Add the device on Spire's **Devices** page first. The page shows this command with the right
values, and the token it asks for:

```bash
curl -fsSL https://github.com/kibotu/spire/archive/refs/tags/v2.4.1.tar.gz | tar xz -C /tmp
sudo sh /tmp/spire-2.4.1/agent/install.sh --url https://spire.example.com --device attic-pi-1a2b
```

The download needs `curl` (`sudo apt install curl`). The agent itself needs systemd, `bash` and
`jq`, and installs the last two where there's `apt`.

| Option | What |
|---|---|
| `--services "ssh docker"` | Units that must be running. You get mail when one isn't. Default: `ssh` |
| `--token-file FILE` | Read the token from a file instead of asking |
| `--uninstall` | Remove the agent, its settings and its state |

**Vulnerabilities:** install [Trivy](https://trivy.dev), then run `install.sh` again, without options.

**With Ansible or similar:** write `/etc/spire-agent/agent.conf`
([example](agent.conf.example)) and `/etc/spire-agent/token` (mode 0600), then run
`install.sh` without options.

## Upgrade

The same two lines with the new version, and no options. It keeps your settings and the token:

```bash
curl -fsSL https://github.com/kibotu/spire/archive/refs/tags/v2.4.1.tar.gz | tar xz -C /tmp
sudo sh /tmp/spire-2.4.1/agent/install.sh
```

## What it sends

| When | What |
|---|---|
| Every minute | Heartbeat, load, memory, disk, temperature, open ports, failed services, and logins, sudo and account changes since the last time |
| Every hour | Updates waiting to be installed (`apt`), last upgrade, when the daily upgrade job last succeeded, whether a reboot is due, Docker containers, and every job on the device's schedule |
| Every night | A Trivy scan of the file system, if Trivy is there |

See for yourself, nothing is sent:

```bash
sudo spire-agent show heartbeat     # or metrics, listeners, updates, schedules, containers
```

## When something's off

```bash
sudo spire-agent status             # can it reach Spire, and does Spire accept it?
journalctl -u 'spire-agent@*' -e    # what it had to say
```

Good to know:

- **Outages lose nothing you'd miss.** Access events wait on the device and are sent later. If
  too many pile up, the oldest are dropped, and Spire tells you there's a gap.
- **Keep the journal.** Some systems, Raspberry Pi OS among them, forget it on every reboot.
  Events from just before a reboot are lost then. `Storage=persistent` in
  `/etc/systemd/journald.conf` fixes that.
- **It runs as root**, because it reads the system log and every program's open ports. The
  systemd unit limits it to writing its own state and apt's package lists.
- **Secrets in commands** are masked before they leave the device, in the common forms like
  `--password=...` or `TOKEN=...`. Not every form can be recognized.
- **Full upgrades by a script** that find nothing to do leave no trace in apt's log. Let the
  script run `touch /var/lib/spire-agent/full-upgrade`, and Spire knows.
- **cron logs that a job started, not how it ended**, so a cron job's result stays unknown;
  systemd timers and anacron say how theirs ended. The "last ran" moments come from the
  journal, with `/var/log/syslog` beside it for machines that forget the journal on reboot.
- **pm2 gets a hint, not a parse**: the processes of the daemon this agent runs as (root)
  are listed; a pm2 under another user is not seen. An `at` job's script is not collected:
  `at -c <id>` shows it, on the device.

## Test

```bash
bash tests/events.sh      # log lines in, events out
bash tests/delivery.sh    # outages, rejected batches, a full queue
bash tests/updates.sh     # the last successful update, from the journal
bash tests/schedules.sh   # what the schedule report means, from made-up files
bash tests/scan.sh        # a scan too big for the server arrives clipped, fixable first
```

`tests/lab` is a Debian container with a real sshd, sudo and journal. Use it to check what these
programs really write before you change `lib/events.jq`.
