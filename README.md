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

**Where do you want to go?**

- Just curious: [Try it](#try-it), five minutes, nothing to configure
- For real: [Set up, once](#set-up-once)
- It's running, and there's a new machine: [Add a device](#add-a-device)
- Everything else, later: [Everyday use](#everyday-use)

## Try it

All you need is git and [Docker](https://www.docker.com/products/docker-desktop/), up and running.

```bash
git clone https://github.com/kibotu/spire
cd spire/backend
./run.sh                                             # Windows: .\run.ps1
docker compose exec web php bin/seed-demo.php        # made-up devices, a month of history
```

Open <http://localhost:18081/dev-login.php>. `./run.sh down` stops it.

Windows says that running scripts is disabled? Allow your own once, then try again:
`Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`

## Set up, once

**What you need**

| Where | What |
|---|---|
| Web host | PHP 8.3 or newer, MySQL 8.4 or MariaDB 10.11 (those two are tested), HTTPS, FTP with TLS |
| Windows | Docker Desktop, [Git for Windows](https://git-scm.com/download/win), and lftp: `choco install lftp` ([Chocolatey](https://chocolatey.org/install), as administrator) |
| macOS, Linux | Docker, and `php`, `composer`, `lftp`, `rsync` and `curl`: `brew install php composer lftp rsync`, or your package manager |

**1. Run it locally first**, as in [Try it](#try-it). That also writes `backend/secrets.yml` with
fresh keys. This file is yours alone: git ignores it, so back it up in your password manager.

**2. At your web host**, create an empty database, and point your domain at the folder
`<your domain>/public` in your FTP account. For `spire.example.com` that's
`spire.example.com/public`. The folder appears with the first deploy.

**3. Fill in `backend/secrets.yml`.** Every setting is explained in there. These are the ones you need:

| Setting | What |
|---|---|
| `app.base_url` | Spire's address, like `https://spire.example.com/` |
| `production.admin_email` | You. Sign-in and alert mails |
| `production.admin_password_hash` | See below |
| `database.host`, `name`, `user`, `password` | From your web host |
| `ftp.host`, `user`, `password`, `remote_path` | From your web host |

For the hash, run this in `backend` and type the password you want to sign in with. Put what it
prints between the quotes:

```bash
docker compose exec web php -r "echo password_hash(readline('Password: '), PASSWORD_DEFAULT), PHP_EOL;"
```

**4. Look first, then deploy**, still in `backend`:

```bash
./deploy.sh --dry-run        # Windows: .\deploy.ps1 --dry-run
./deploy.sh                  # Windows: .\deploy.ps1
```

It tests, uploads, sets up the database and checks the result. When it says `Deployed.`, open your
address and sign in. Next, [add a device](#add-a-device).

No FTP? Upload `public`, `src`, `migrations`, `bin`, `vendor` and `secrets.yml` yourself,
serve only `public`, and run `php bin/migrate.php`.

## Add a device

Any Linux machine with systemd. It needs `curl`, which most have (`sudo apt install curl` if not).

1. In Spire, open **Devices**, give it a name and press **Add device**.
2. Spire shows a command and a token. Copy the token, you see it only this once.
3. Log in to the device and run the command. When it asks for the token, paste it. Nothing
   appears while you do, that's on purpose.
4. `heartbeat accepted` means it worked. The device is on the home page within a minute.

Closed the window too early? **New token** on the Devices page shows both again.

Want known vulnerabilities too? Install [Trivy](https://trivy.dev) on the device, then run the
[two upgrade lines](agent/README.md#upgrade).

Many devices, or a tool like Ansible? See [agent/README.md](agent/README.md).

## Everyday use

Most days: nothing. Spire writes when it needs you. Otherwise:

| You want to | Do this |
|---|---|
| know if all is well | Open the home page. What needs you is at the top, with the command that fixes it |
| see what runs when | Open **Schedules**: every cron, timer and anacron job, when it last ran and when it is due again |
| confirm that something was you | Press "I know about this" on the alert |
| check that a device can report | On the device: `sudo spire-agent status` |
| replace a token | **Devices**, "New token". On the device, run the command it shows, plus your `--services` if you set any |
| retire a device | **Devices**, "Remove". Its history stays until you delete that too |
| change a setting | Edit `backend/secrets.yml` and deploy again |
| update Spire | `git pull`, check [CHANGELOG.md](CHANGELOG.md), deploy again. Then [upgrade the agents](agent/README.md#upgrade) |

### When you get mail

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
./test.sh                        # everything. Windows: .\test.ps1
./test.sh --filter AlertsTest    # one part
```

[backend/README.md](backend/README.md) has the API and the code, [CHANGELOG.md](CHANGELOG.md)
what changed. Apache-2.0.
