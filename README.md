# ferry

Carry your Claude Code conversations — and the files that make a machine feel like *yours* — between computers through a hub you control.

> **Status: alpha (0.3.0-alpha).** Interfaces and the hub's on-disk format may still change. No release tags are published; install from `main`. Built and tested locally with simulated machines and a hub. Module path: `github.com/kilgaloon/ferry`.

## Why

Claude Code keeps each conversation as a local file (`~/.claude/projects/<encoded-path>/<id>.jsonl`). There is no built-in way to start a conversation on one machine and continue it on another. `ferry` adds a **hub** — any always-on machine — that your computers **push** conversations to and **pull** them from. Besides sessions it can carry your `CLAUDE.md` / `AGENTS.md` files, project memory, skills, agents and commands, so a second machine behaves like the first.

```
 MacBook 1 ──push/pull──┐
                         ├──►  hub (always-on box, e.g. your devbox)  ◄── web UI
 MacBook 2 ──push/pull──┘
```

## Install

```
GOPROXY=direct GOBIN=$HOME/.local/bin go install github.com/kilgaloon/ferry@main     # one binary: client and hub
ferry version
```

- **`GOPROXY=direct`** is needed during alpha. There are no release tags, and the Go module proxy caches branch lookups (and an early `v0.2.0` tag that has since been deleted from GitHub but stays in the proxy forever), so `@latest` and `@main` through the proxy can install an old build.
- **Needs Go 1.25 or newer.** This repository uses git's SHA-256 object format, and older Go toolchains cannot fetch it directly (`fatal: mismatched algorithms: client sha1; server sha256`). With an older Go, pin a commit through the proxy instead, which works with any Go version (it downloads the newer toolchain that `go.mod` asks for): `GOBIN=$HOME/.local/bin go install github.com/kilgaloon/ferry@<commit>`.
- **`GOBIN`** puts the binary where your shell will find it; without it Go installs to `~/go/bin`.
- To **update**, run the same command again.
- Or build from source: `go build -o ~/.local/bin/ferry .` — and cross-compile for a hub machine with `GOOS=linux GOARCH=amd64 go build -o ferry-linux .`, then copy it over (copy to a temporary name and `mv` it into place, which works even while the old binary is running).

## Quick start

**1. Start the hub** on the always-on machine. Bind it to an address your other machines can reach — for example its Tailscale address (traffic is already encrypted there):

```
ferry serve --ui --bind 100.x.y.z          # prints a token ONCE; save it
```

The default bind is `127.0.0.1` (this machine only). If you bind to a specific address, `127.0.0.1` is **no longer reachable** — use that address for clients on the hub machine too.

**2. Configure the first machine**

```
ferry init                                  # hub URL (http://100.x.y.z:7777) + the admin token printed in step 1
ferry key new                               # create the signing key (optional but recommended)
```

**3. Connect every other machine** — no tokens or keys to copy by hand:

```
ferry join --from devbox                    # over SSH, from any machine that already has ferry set up
# or, without SSH access:
ferry pair                                  # on a configured machine → prints:  ferry join http://100.x.y.z:7777 K7M2-9QXA-TF3R
ferry join http://100.x.y.z:7777 K7M2-9QXA-TF3R --machine macbook-2     # on the new machine (code works once, for 10 minutes)
```

Each machine gets its **own named token** (see `ferry devices`) and, if the first machine has a signing key, the same key. Check `ferry key id` prints the same value everywhere.

**4. Move a conversation**

```
cd ~/Projects/myapp
ferry ls                                    # this machine + the hub in one table
ferry push                                  # pick sessions to upload
# …on the other machine, in the same project…
ferry pull                                  # pick sessions to download
claude --resume
```

The first push/pull in a directory asks which hub project it belongs to; the answer is remembered, so directory names and paths may differ per machine.

## Running the hub as a service

`ferry serve --install` writes and starts a service for the current user — a **systemd user unit** on Linux (`~/.config/systemd/user/ferry.service`) or a **launchd agent** on macOS (`~/Library/LaunchAgents/io.ferry.hub.plist`). On Linux, `loginctl enable-linger $USER` keeps it running when you're logged out.

```
systemctl --user status ferry            # is it running?
systemctl --user restart ferry           # restart (keeps the admin token, devices and all data)
systemctl --user stop ferry / start ferry
journalctl --user -u ferry -f            # live logs
```

Update to a new build and restart:

```
GOPROXY=direct GOBIN=$HOME/.local/bin go install github.com/kilgaloon/ferry@main     # the unit runs ~/.local/bin/ferry
systemctl --user restart ferry           # if the install complains the file is busy: stop, install, start
```

To change how it runs (bind address, port, `--ui`), edit the `ExecStart` line in the unit, then `systemctl --user daemon-reload && systemctl --user restart ferry`. Bind to a private-network address (for example Tailscale's) rather than `0.0.0.0`, which listens on every interface. On macOS use `launchctl unload|load -w ~/Library/LaunchAgents/io.ferry.hub.plist`.

The admin token is printed only on a foreground first start. Run `ferry serve --new-token` once in a terminal if you did not keep it, then start the service; other machines should connect with `ferry join` rather than sharing that token.

## Commands

| Command | What it does |
|---|---|
| `ferry serve [--dir D] [--port P] [--bind ADDR] [--ui] [--tls-cert F --tls-key F] [--new-token]` | Run the hub. Defaults: dir `~/.ferry`, port 7777, bind `127.0.0.1`. `--ui` serves the web UI at `/`. `--new-token` rotates the token. |
| `ferry serve --install [--dry-run]` | Install the hub as a systemd (Linux) or launchd (macOS) service that starts on boot. The token is only printed on a foreground start — run `ferry serve --new-token` once first if you haven't saved it. |
| `ferry init [--hub-url U] [--token T] [--machine NAME] [--sign]` | Manual setup with a token (normally only the first machine; others use `join`). Save hub URL and token for this machine (config is mode 0600). `--machine` sets the name recorded in the audit log (default: hostname). `--sign` creates a signing key if there is none. |
| `ferry ls [--hub\|--local] [-q TEXT] [-g TEXT] [--full]` | One table of the current project's sessions on **both** this machine and the hub (see below). |
| `ferry push [ID...] [--all] [-q\|-g TEXT]` | Upload sessions. No IDs → interactive picker. |
| `ferry pull [ID...] [--all] [-q\|-g TEXT]` | Download sessions. No IDs → interactive picker. |
| `ferry rm ID` | Move a hub session to the hub's trash (asks first). |
| `ferry projects` | Show this machine's directory→project mappings and the projects on the hub. |
| `ferry map [NAME]` | (Re)map the current directory to a hub project. |
| `ferry join --from HOST [--machine NAME] [--hub-url URL]` | Connect this machine using the setup of another machine reachable over SSH: hub URL, a **new device token for this machine**, and the signing key. Nothing is shown or copied by hand. |
| `ferry join HUB_URL CODE [--machine NAME]` | Connect using a one-time code from `ferry pair`. |
| `ferry pair` | On a configured machine: print a one-time join command (valid 10 minutes, single use). |
| `ferry devices [revoke NAME]` | List the machines that can use the hub (name, created, last used) or cut one off. The original token shows as `admin` and is rotated with `ferry serve --new-token`. |
| `ferry key new\|show\|import\|id\|remove` | Manage the signing key — see [Integrity & signing](#integrity--signing). |
| `ferry version`, `ferry help` | |

IDs are session UUIDs; **a unique prefix is enough** (`ferry pull 2d50283b`).

### `ferry ls`

```
project "protokol" — 3 local, 5 on hub, 5 shown   (machine: mac-a)
  #  updated     turns   size  id        state               signature title
  1  12-13 10:15    22 608.8K  2d50283b  local ahead → push  ok        Docker image storage on devbox
  2  12-10 17:04    21 479.6K  a4a3aaec  synced              ok        PC storage usage analysis
  3  12-09 09:12    14 301.0K  7c1e90ab  only hub → pull     unsigned  Order-processing workflow
```

- **state:** `synced`, `local ahead → push`, `hub ahead → pull`, `only local → push`, `only hub → pull`, `DIVERGED` (both sides have changes the other lacks).
- **signature:** status of the hub copy against *this machine's* key (`ok`, `unsigned`, `otherkey`, `BADSIG`, `TAMPERED?`; `-` if you have no key or the session is local-only).
- `--hub` / `--local` restrict to one side; `-q TEXT` filters title/first prompt; `-g TEXT` searches inside conversations (slower); `--full` prints whole ids.

### Flags for push/pull

| Flag | Meaning |
|---|---|
| `-n` | Dry run: show the plan, change nothing. |
| `-p NAME` | Hub project name for this run (otherwise the saved mapping). |
| `--yes` | Accept the default answer to every prompt. Defaults never overwrite and never trust unsigned data. |
| `--resolve local\|hub\|both\|skip` | Answer conflicts non-interactively. |
| `--allow-unsigned` | Install hub content that has no signature without asking (only relevant if you have a key). |
| `--memory yes\|no` `--files yes\|no` `--user yes\|no` | Include the [extras](#extras-carry-the-rest-of-your-setup). Unset → asked. |
| `--no-sessions` | Sync only the extras. |
| `--force-live` | Don't ask about sessions modified in the last 60 s. |

While transferring, `ferry` shows `[3/66]` counters, a progress bar for transfers over ~1 MB (terminals only), a "comparing with hub…" line during the scan, and a final summary (`push: 12 done, 3 skipped, 0 failed · 48.2M in 6.1s`). Output through a pipe or with `--yes` in scripts stays plain.

## Extras: carry the rest of your setup

Sessions alone don't make another machine feel the same. Each extra is asked about separately on push/pull (or set with a flag):

| Flag | What | Notes |
|---|---|---|
| `--memory` | the project's Claude memory folder | |
| `--files` | project `CLAUDE.md`, `AGENTS.md`, `CLAUDE.local.md`, `.claude/` | files tracked by git are skipped (use git for those); `.claude/settings.local.json` excluded |
| `--user` | `~/.claude/` `CLAUDE.md`, `AGENTS.md`, `keybindings.json`, `skills/`, `agents/`, `commands/` | `settings.json` and credentials are **never** synced |

- New files are copied after one confirmation; files that differ go through the same conflict prompt as sessions.
- **Symlinks:** a symlink to a regular file (e.g. `AGENTS.md → crew/agents/AGENTS.md`) is followed and its **contents** are stored. On pull, an existing symlink is **never replaced** — the file it points to is updated instead; a dangling symlink is skipped with a warning. Symlinks to directories are skipped with a warning (sync those with git).
- Never synced: `__pycache__/`, `*.pyc`, `.DS_Store`, `node_modules`, `.git`, Claude Desktop's `skills/synced/`, files over 64 MB.
- Configure which extras default to *yes* with `"sync": ["memory", …]` in the config.

## Behavior

- **Always ask, never guess.** Every ambiguous situation is a prompt with a flag for scripts:
  - **Conflict** (copies differ): `[l]ocal wins · [h]ub wins · [b]oth · [s]kip`. *Both* keeps the loser next to the winner as `<name>.conflict-<time>` (not `.jsonl`, so Claude won't list it).
  - **Live session:** a session modified in the last 60 s may still be running; you're asked first.
  - **Unsigned hub content** (when you have a key): asked, default no.
  - **Extras** are asked about individually.
- **Same / ahead / behind / diverged** is decided by content hashes. Session files are append-only, so "my copy is a prefix of the other" simply means the other is ahead — that is not a conflict.
- **Nothing is deleted** by push/pull. Deletion happens only via `ferry rm` or the UI, into a hub trash folder, with confirmation.
- **Project mapping.** The hub knows projects by name; each machine maps a local directory to a name (first use asks, suggesting the directory name and existing hub projects). Different names/paths per machine are fine.
- **Sync unit:** one session = `<id>.jsonl` plus its `<id>/` subdirectory (subagent data), optionally plus `memory/`.

## Integrity & signing

**Always on**
- Every upload carries the SHA-256 of the session. The hub stages the data, re-hashes it and rejects a mismatch (HTTP 422) *before* anything is replaced.
- Every download is staged and checked against the hub's hash and against what it listed; nothing is installed on a mismatch. Extras are verified the same way (the hub's manifest is read back after a push).
- The hub keeps an append-only **audit log** (`<dir>/audit.log`): time, operation, project, session, size, sha, **machine name**, source address, whether it was signed and with which key id. The UI shows the log and each session's history.
- If a hub file changes outside ferry (e.g. edited on disk), its hash no longer matches the record made at push time and it is flagged `TAMPERED?`.

**Signing (optional, recommended)** — HMAC-SHA256 with a secret key that never leaves your machines:

```
ferry key new            # first machine (or: ferry init --sign)
ferry key show           # copy it to your other machines yourself — password manager, scp; NOT through the hub or a chat
ferry key import         # on the other machines
ferry key id             # must print the same 8 hex chars everywhere
```

- Pushes are signed over `project + id + sha` (extras: per file). The hub stores the signature beside the data but cannot create or alter one.
- Pulls verify before installing: `ok` installs; `unsigned` asks (default no, or `--allow-unsigned`); `otherkey`, `BADSIG` and `TAMPERED?` are **always refused**.
- A machine without a key skips verification and pushes unsigned (with a reminder). Sessions pushed before a key existed show `unsigned` until pushed again.
- UI renames are stored as hub metadata, never inside the conversation file, so they don't break signatures. (A hub-side title is a label for the UI and `ferry ls`; it is not written into the conversation file on pull.)
- **Why it matters:** a resumed conversation drives an agent that can run tools. Anyone able to write to the hub could otherwise plant instructions that look like earlier turns of your own conversation.
- **Limits:** signing proves the content came from a holder of your key and wasn't altered afterwards. It does not protect against someone who has both the hub token *and* your key, and it can't judge whether a conversation is honest. The browser UI can't verify signatures (it has no key); it only shows what is recorded.

## Web UI

Start the hub with `--ui` and open its address in a browser; sign in with the token.

- **Projects** in the sidebar → tabs **Sessions**, **Memory**, **Project files**.
- **User config** entry: the `~/.claude` files stored on the hub.
- **Audit log** entry: the latest pushes, deletes and renames with machine names.
- Sessions: search (title/first prompt, or full text), last-push machine, signature record, per-session history, read-only conversation view, download, rename, delete (to trash).
- Files: view, download, delete (to trash).
- Pushing and pulling stay in the CLI, because only the CLI can write to a local `~/.claude`.
- Conversation content is rendered as plain text, never as HTML.

## Configuration

Client: `~/.config/ferry/config.json` (mode 0600; override with `FERRY_CONFIG`, `FERRY_HUB`, `FERRY_TOKEN`)

```json
{
  "hub": "http://100.x.y.z:7777",
  "token": "…",
  "projects": { "/Users/me/Projects/protokol": "protokol" },
  "sync": ["memory"],
  "machine": "macbook-pro",
  "signKey": "…64 hex chars… (secret, never sent to the hub)"
}
```

Hub: `--dir` (default `~/.ferry`):

```
<dir>/ferry.json                            admin token hash + device token hashes
<dir>/audit.log                             append-only audit log
<dir>/projects/<p>/sessions/<id>.jsonl      conversations (+ <id>/ subdirs)
<dir>/projects/<p>/sessions/<id>.sig.json   signature record      <id>.meta.json   UI title
<dir>/projects/<p>/memory/  files/          extras
<dir>/user/                                 user-level extras
<dir>/sigs/<kind>/<project>.json            signature records for extras
<dir>/.trash/                               deleted items
```

## Hub API

HTTP + JSON, `Authorization: Bearer <token>`; the machine name travels in `X-Ferry-Machine`.

```
GET    /api/ping
GET    /api/devices
POST   /api/devices                               {"name":…} → {name, token}   (token shown once)
DELETE /api/devices/{name}
POST   /api/pair                                  {id, blob}  open a one-time pairing offer
POST   /api/pair/redeem                           {id, name} → {name, token, blob}   (unauthenticated; rate-limited)
GET    /api/projects
GET    /api/projects/{p}/sessions?q=&g=
GET    /api/projects/{p}/sessions/{id}/tar        (headers: X-Ferry-SHA, X-Ferry-Size, X-Ferry-Sig, X-Ferry-KeyID)
GET    /api/projects/{p}/sessions/{id}/raw
GET    /api/projects/{p}/sessions/{id}/hash?n=    sha of the first n bytes (ahead/behind detection)
GET    /api/projects/{p}/sessions/{id}/history
PUT    /api/projects/{p}/sessions/{id}            tar body; If-Match, X-Ferry-SHA required; X-Ferry-Sig/KeyID optional; ?keep=1
PATCH  /api/projects/{p}/sessions/{id}            {"title": …}
DELETE /api/projects/{p}/sessions/{id}            → trash
GET    /api/audit?limit=&project=
GET    /api/bundle/{kind}/manifest?project=       kind = memory | files | user
POST   /api/bundle/{kind}/fetch?project=          {"paths":[…]} → tar
PUT    /api/bundle/{kind}?project=                tar body; ?keep=1
PUT    /api/bundle/{kind}/sigs?project=           signature records for pushed files
GET    /api/bundle/{kind}/file?project=&path=     [&download=1]
DELETE /api/bundle/{kind}/file?project=&path=     → trash
```

## Security

Sessions contain source code, secrets and tool output.

- Token auth is required for every API call. Tokens are stored **hashed** on the hub (`ferry.json`) and shown once. Each machine has its **own named token**, so one can be revoked (`ferry devices revoke NAME`) without touching the others; the audit log records which device made each change.
- **Pairing codes** (`ferry pair`) are 12 characters from a 31-symbol alphabet (~59 bits), single-use and valid for 10 minutes. The hub only sees an id derived from the code (PBKDF2) and a blob encrypted with a different PBKDF2-derived key (AES-256-GCM), so it can never read the signing key inside. The redeem endpoint is the only unauthenticated one; it answers wrong, expired and used codes identically and rate-limits an address after 10 failures per 10 minutes.
- `ferry join --from` relies on SSH for confidentiality and authenticity; the hub URL is refused if the source machine only knows the hub as `localhost`, and nothing is created on the hub before that check passes.
- The hub binds to `127.0.0.1` by default. For remote use: an address on a private network such as Tailscale/WireGuard, an SSH tunnel, or `--tls-cert/--tls-key`. Binding to a non-loopback address without TLS prints a warning.
- Archive extraction rejects absolute paths, `..`, and anything outside the expected names; project names and ids are validated.
- Data is staged and verified before it replaces anything. Conversation files are never edited in place by the hub or UI.
- No telemetry, no outbound network calls.
- **If a token leaked**: revoke that device (`ferry devices revoke NAME`) and re-join it, or rotate the admin token with `ferry serve --new-token` (device tokens stay valid).
- Treat the signing key like an SSH private key.

## Troubleshooting

- **`connection refused` on the hub machine itself** — the hub was started with `--bind <address>`; use that address (not `localhost`) in `ferry init`.
- **`REFUSED … (otherkey)`** — this machine's key differs from the one that signed the data. Compare `ferry key id` on both machines.
- **`REFUSED … (TAMPERED?)`** — the hub file changed after it was recorded at push time. Inspect the hub copy (and its audit history) before trusting it; push again from a machine you trust to replace it.
- **`integrity check failed` / 422** — the data changed or was corrupted in transit, often because a running session grew while uploading. Run the command again.
- **`ferry join` says the code is invalid or expired** — codes work once, for 10 minutes, and ten wrong tries from one address lock that address out for a while. Run `ferry pair` again.
- **`ferry join --from` says the hub only works on that machine** — the source machine reaches the hub as `localhost`. Pass `--hub-url http://<hub address>:7777`.
- **`ferry ls` says `unsigned` for old sessions** — pushed before a key existed; `ferry push` them again.
- **Hub shows old behavior after an update** — a running process keeps its old code; restart `ferry serve`.

## Non-goals

Syncing `settings.json` or credentials; two machines editing one live session at once; merging diverged conversations (you get "keep both" instead).

## Open items

- **No release tags (alpha):** install with `GOPROXY=direct …@main`. The Go proxy still lists a stale `v0.2.0` from before that tag was deleted, so `@latest` through the proxy returns it; a future tag must be higher than `v0.2.0` to take over `@latest`.
- **SHA-256 repository (known limitation):** `GOPROXY=direct` needs Go 1.25+ (tested: Go 1.25.2 works, Go 1.24.5 fails with "mismatched algorithms"). Installing through the proxy by commit hash works with older Go. For a wider audience, recreate the repository with the default SHA-1 format under a **new name** — the existing module path's proxy history (stale `v0.2.0`) cannot be cleaned.
- **Remotes (idea, not built):** named remotes like git (`ferry remote add mac2 http://…`, `ferry pull --from mac2`), so any machine running `ferry serve` can act as a peer and the devbox is just the default. The protocol already supports it.
- **Windows:** the encoding of `~/.claude/projects` directory names is unverified there.
- **Browser UI** has been syntax-checked and its endpoints tested, but not clicked through in a browser.
- **Service install:** the systemd user unit is in use on a Linux host (start, restart, enable and linger all confirmed there). The launchd agent output is verified but has not been installed by the tests.
