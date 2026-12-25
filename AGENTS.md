# Working on Spire

For anyone who changes this repository, human or AI. What Spire is and how to use it is in
[README.md](README.md), the code and API in [backend/README.md](backend/README.md).

## What it's for

Three questions, answered at a glance: is every device **patched**, is it **running**, has it been
**hacked**? A change that doesn't help answer one of them probably doesn't belong here.

## Rules that don't bend

- **It knows nobody's home.** This repository is public. No real host names, addresses, domains,
  user names, tokens or mail addresses, not in code, tests, docs, screenshots or commit messages.
  Use `spire.example.com` and made-up devices like `attic-pi-1a2b`.
- **Never promise safety.** It's "no signs of intrusion", never "safe". Missing or old data means
  "unknown", never "fine".
- **Devices only talk outwards.** The agent opens no port and takes no orders.
- **Whatever a device sends is untrusted.** Validate it on the way in, escape it on the way out.
- **Secrets stay out** of git, logs, URLs and process lists. `backend/secrets.yml` is never committed.
- **Applied migrations are history.** Change the schema with a new file, never by editing an old one.

## What good looks like

- **Action items first**, with the command that fixes them. Then the overview, then the details.
- **No noise.** If everything that can be done has been done, say so. Vulnerabilities without a fix
  are one quiet line and never turn a device red.
- **Mail right away only if it's urgent.** Everything else waits for the daily digest. Security
  alerts stay open until someone acknowledges them.
- **People, automation, strangers and the system** are told apart in the activity log.
- **Works on a phone and a desktop**, by day and by night. Long lists scroll, and can be searched
  and filtered. Pick the element that suits the information, not the fanciest one.
- **Boring technology.** Plain PHP, MySQL or MariaDB, bash, and d3 as the only library. No
  framework, no build step, no third-party requests. A new dependency needs a very good reason.
- **Say it once.** One source for every fact, in code and in docs. Delete what isn't used.
- **Meaningful tests.** Test behaviour that would hurt if it broke, through the real API and database.

## How we write

Informal, short, friendly and humble, like a good colleague explaining it. Plain words, no
marketing, no emojis. Comments say why, not what.

Setup docs have to work for someone tired: numbered steps, every prerequisite named, commands that
can be pasted as they are and run twice without harm, Windows included. "Set up once" and
"everyday use" stay separate. Error messages say what to do next.

## Before you say it's done

```bash
cd backend && ./test.sh                          # Windows: .\test.ps1
bash agent/tests/events.sh && bash agent/tests/delivery.sh        # from the root, on Linux
```

- Every `.sh` script in `backend/` has a `.ps1` twin. Change both.
- Changed the look? Check it at phone and desktop width, in both themes.
- Changed something a user notices? Add it to `CHANGELOG.md`, under "Unreleased".
- Run the commands you document. Say plainly what you couldn't test.

For bigger work, update [progress.md](progress.md) before each step, and tick a step only once its
check has passed. Commit, push, tag and deploy only when asked to.

## Releasing

The version is in `agent/VERSION`, `backend/src/Api.php` and the commands in `agent/README.md`. CI
checks that the first two match. Then date the changelog entry and tag it `vX.Y.Z`. Push the tag
before you deploy: the Devices page tells people to download exactly that tag.
