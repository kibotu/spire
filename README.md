# Spire

Three questions about your own machines, answered on one page:

- **Patched?** Is every update that exists installed?
- **Running?** Is every device reporting, and every service up?
- **Hacked?** Who logged in, who used sudo, and does any of it look wrong?

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/home-dark.png">
  <img src="docs/home-light.png" alt="The home page: three answers, a to-do list, a timeline of the last week, and one card per device">
</picture>

What needs you comes first, with the command that fixes it. Then what happened, on a timeline.
Then every detail, one click deeper. When there's nothing to do, it says so and leaves you alone.

It's made for a handful of Linux machines and the person who looks after them. Self-hosted,
one account, no cloud.

## How it works

```text
your devices                              your web host
┌─────────────────────────┐              ┌──────────────────────┐
│ agent                   │  HTTPS, out  │ PHP + MySQL          │
│ heartbeat, updates,     │ ───────────► │ portal, alerts, mail │
│ logins, sudo, services  │              │                      │
└─────────────────────────┘              └──────────────────────┘
```

Devices only talk outwards. Nothing new listens on them, and Spire can't reach into them.

The portal runs on ordinary PHP hosting. The agent is one bash script, for any Linux with
systemd. Pending updates are read from `apt`, so on other distributions "Patched?" stays unknown.

## Try it

All you need is Docker.

```bash
git clone https://github.com/kibotu/spire && cd spire/backend
./run.sh                                             # Windows: .\run.ps1
docker compose exec web php bin/seed-demo.php        # made-up devices, a month of history
```

Open <http://localhost:18081/dev-login.php>. `./run.sh down` stops it.

## Run it for real

You need a web host with PHP 8.3 or newer, MySQL 8.4 or MariaDB 10.11 (those two are tested),
and HTTPS.

1. `./run.sh` wrote `backend/secrets.yml` with fresh keys. Fill in your address, your mail,
   the database and the FTP account. Every setting is explained in the file.
2. Choose a password and put its hash into `production.admin_password_hash`:

   ```bash
   docker compose exec web php -r 'echo password_hash("your password", PASSWORD_DEFAULT);'
   ```

3. `./deploy.sh` (Windows: `.\deploy.ps1`) tests, uploads, migrates the database and checks
   the result. Add `--dry-run` to only look.

No FTP? Upload `public`, `src`, `migrations`, `bin`, `vendor` and `secrets.yml` yourself,
serve only `public`, and run `php bin/migrate.php`.

## Add a device

Open **Devices**, give it a name, and run the command it shows you on the device. It asks for
the token, which you see exactly once. A minute later the device is on the home page.

Install [Trivy](https://trivy.dev) on the device as well if you want known vulnerabilities.
More about the agent, and how to install it with a tool like Ansible, in
[agent/README.md](agent/README.md).

## When you get mail

| When | What |
|---|---|
| Right away | A login from a new address, or after many failed attempts. Someone using sudo for the first time, or being refused. New accounts. A new open port. A forged log entry. A silent device, a service that's down, a disk that's nearly full. |
| Once a day | Everything else worth doing. Nothing to do, no mail, except a short "all quiet" on Mondays so you know it still works. |

Everyday problems close themselves once they're fixed. Security concerns stay open until you
say "I know about this". The first hour of a new device counts as normal, so it starts quiet.

## What it can't do

- **It can't promise you're safe.** It says "no signs of intrusion", and means exactly that.
  Whoever has root on a device can make it lie. What it sent before that is safe with Spire.
- **It can't notice that everything is gone.** Alerts are checked whenever any device reports.
  If all of them go silent at once, say in a power cut, nobody is left to trigger the mail.
  If your host has cron, one line closes that gap:

  ```cron
  * * * * * php /path/to/bin/evaluate-alerts.php
  ```

- **It doesn't nag about what you can't fix.** Vulnerabilities without an update are one quiet
  line, with a list to download. They never turn a device red.

## Security

- Each device has its own token. It can only report, and only for itself. Only its hash is stored.
- One admin account, with throttled sign-in and protection against cross-site requests.
- Logs are untrusted input. An event only counts if the system proves which program wrote it.
- The agent removes passwords and tokens from commands before it sends them. It knows the
  common forms, not every form, so still keep secrets out of command lines.
- No third-party scripts, fonts or trackers. The one library, d3, is included.

Found a hole? Please report it privately, through the repository's Security tab.

## Working on it

```bash
cd backend
./test.sh                        # everything
./test.sh --filter AlertsTest    # one part
```

[backend/README.md](backend/README.md) has the API and the code, [CHANGELOG.md](CHANGELOG.md)
what changed. Apache-2.0.
