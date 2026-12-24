# Spire agent

One bash script and three systemd timers. It tells Spire how a machine is doing, over
outgoing HTTPS. It opens no port and takes no orders.

## Install

Add the device on Spire's **Devices** page first. The page shows this command with the right
values, and the token it asks for:

```bash
git clone --depth 1 --branch v2.0.0 https://github.com/kibotu/spire /tmp/spire
sudo sh /tmp/spire/agent/install.sh --url https://spire.example.com --device attic-pi-1a2b
```

It needs systemd, `bash`, `curl` and `jq`, and installs the last three itself where there's `apt`.

| Option | What |
|---|---|
| `--services "ssh docker"` | Units that must be running. You get mail when one isn't. Default: `ssh` |
| `--token-file FILE` | Read the token from a file instead of asking |
| `--uninstall` | Remove the agent, its settings and its state |

**Upgrade:** fetch the new version and run `install.sh` without options. It keeps your settings.

**Vulnerabilities:** install [Trivy](https://trivy.dev), then run `install.sh` again.

**With Ansible or similar:** write `/etc/spire-agent/agent.conf`
([example](agent.conf.example)) and `/etc/spire-agent/token` (mode 0600), then run
`install.sh` without options.

## What it sends

| When | What |
|---|---|
| Every minute | Heartbeat, load, memory, disk, temperature, open ports, failed services, and logins, sudo and account changes since the last time |
| Every hour | Updates waiting to be installed (`apt`), last upgrade, whether a reboot is due, Docker containers |
| Every night | A Trivy scan of the file system, if Trivy is there |

See for yourself, nothing is sent:

```bash
sudo spire-agent show heartbeat     # or metrics, listeners, updates, containers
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

## Test

```bash
bash tests/events.sh      # log lines in, events out
bash tests/delivery.sh    # outages, rejected batches, a full queue
```

`tests/lab` is a Debian container with a real sshd, sudo and journal. Use it to check what these
programs really write before you change `lib/events.jq`.
