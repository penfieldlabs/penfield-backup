# Penfield Backup

For most people, the easiest one-off backup is the web portal: open [portal.penfield.app](https://portal.penfield.app) and click **Export**.

If you want scheduled `cron` or `systemd` backups, headless automation, or simply prefer a CLI — `penfield-backup` is a zero-dependency Python 3 CLI backed by Penfield's official `/api/v2/exports` endpoint. Install it via Homebrew, `pipx`, or `pip`, or run `penfield_backup.py` directly as a standalone single-file script.

The downloaded `.zip` is the official Penfield export bundle (containing `manifest.json` and JSONL/media files) and is directly restorable with [`penfield-import`](https://github.com/penfieldlabs/penfield-import).

## Requirements

- Python 3.8+ (standard library only — zero third-party runtime dependencies)
- A Penfield account

## Installation

### Homebrew (macOS / Linux)

```bash
brew install penfieldlabs/tap/penfield-backup
```

### `pipx` (isolated CLI install)

```bash
pipx install penfield-backup
```

### `pip` (in a virtual environment)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install penfield-backup
```

### Standalone script (no install required)

Download [`penfield_backup.py`](penfield_backup.py) and run it directly with Python 3.8+:

```bash
python3 penfield_backup.py --version
```

## Quick Start

```bash
# Interactive sign-in (OAuth 2.0 Device Code, read-only) and download into ./penfield-backups/
penfield-backup

# Write to a specific directory and keep only the newest 14 backups
penfield-backup -o ~/backups/penfield --keep 14

# Write atomically to a single exact .zip path
penfield-backup -o ~/backups/latest-penfield.zip

# Silent on success (ideal for cron), errors still go to stderr
penfield-backup -o ~/backups/penfield --keep 30 --quiet

# Remove cached local OAuth credentials
penfield-backup --logout
```

> Using the standalone script without installing? Replace `penfield-backup` with `python3 penfield_backup.py` in any command above.

## Authentication

`penfield-backup` supports two authentication methods, resolved in this order:

1. **`--api-key-file <path>`** (recommended for cron/servers): reads a Penfield API key from a private file owned by the current user with private permissions (`0600` or `0400`, no group/other access; symlinks and group/world-accessible files are refused).
2. **`PENFIELD_API_KEY`** environment variable (convenient for CI/containers).
3. **OAuth 2.0 Device Code flow** (default for interactive use): requests read-only (`read offline_access`) access, opens `portal.penfield.app/device`, and caches tokens at `~/.config/penfield-backup/auth.json` (`0600`) with automatic token refresh.

> Note: There is intentionally no `--api-key` CLI argument so secrets never appear in shell history or `ps` output.

To prepare an API key file for headless backups:

```bash
mkdir -p -m 700 ~/.config/penfield-backup
install -m 600 /dev/null ~/.config/penfield-backup/api-key
printf '%s\n' 'YOUR_PENFIELD_API_KEY' > ~/.config/penfield-backup/api-key
```

## Automated Backups

### Crontab (daily at 03:15 local time, retaining the latest 30 backups)

Use the full path to the installed `penfield-backup` binary (find it with `command -v penfield-backup`), or invoke `python3 /path/to/penfield_backup.py` for the standalone script:

```cron
# Installed via Homebrew, pipx, or venv (replace path with output of `command -v penfield-backup`)
15 3 * * * /usr/local/bin/penfield-backup --api-key-file $HOME/.config/penfield-backup/api-key -o $HOME/backups/penfield --keep 30 --quiet

# Or using the standalone script directly
15 3 * * * /usr/bin/python3 /path/to/penfield_backup.py --api-key-file $HOME/.config/penfield-backup/api-key -o $HOME/backups/penfield --keep 30 --quiet
```

### systemd user timer

`~/.config/systemd/user/penfield-backup.service` (replace `ExecStart` with your installed `penfield-backup` path or `/usr/bin/python3 /path/to/penfield_backup.py`):

```ini
[Unit]
Description=Penfield automated backup
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=%h/.local/bin/penfield-backup --api-key-file %h/.config/penfield-backup/api-key -o %h/backups/penfield --keep 30 --quiet
```

`~/.config/systemd/user/penfield-backup.timer`:

```ini
[Unit]
Description=Daily Penfield backup

[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
```

Enable and test:

```bash
systemctl --user daemon-reload
systemctl --user enable --now penfield-backup.timer
systemctl --user start penfield-backup.service
```

## CLI Options

| Flag | Description |
|------|-------------|
| `-o, --output PATH` | Output directory (default `./penfield-backups`, writes `penfield-backup-YYYYMMDD-HHMMSS.zip`) or exact `.zip` path |
| `--keep N` | Retain only the newest `N` `penfield-backup-*.zip` files in the output directory (prunes only after the new ZIP passes verification) |
| `-q, --quiet` | Suppress normal stdout on success; actionable errors still print to stderr with non-zero exit |
| `--timeout SECONDS` | Max seconds to wait for export job generation (default `600`) |
| `--api-key-file PATH` | Path to a `chmod 600` file containing a Penfield API key |
| `--api-base URL` | Override API base URL (default `https://api.penfield.app`) |
| `--auth-base URL` | Override OAuth base URL (default `https://auth.penfield.app`) |
| `--logout` | Remove cached local OAuth credentials and exit |
| `--version` | Show version and exit |

### Environment variables

| Variable | Effect |
|----------|--------|
| `PENFIELD_API_KEY` | Penfield API key for headless backups (used if `--api-key-file` is not passed) |
| `NO_COLOR` | Disable colored output (see [no-color.org](https://no-color.org)) |

## Calling `/api/v2/exports` Directly

If you are building your own backup integration, you can call the official export API directly:

```bash
# 1. Exchange your Penfield API key for a Bearer token (or use an OAuth access token directly)
TOKEN=$(curl -fsS -X POST https://api.penfield.app/api/v2/auth/token \
  -H "Authorization: Bearer $PENFIELD_API_KEY" | python3 -c "import sys,json; print(json.load(sys.stdin)['data']['access_token'])")

# 2. Start an export job (returns HTTP 202 with data.id)
JOB_ID=$(curl -fsS -X POST https://api.penfield.app/api/v2/exports \
  -H "Authorization: Bearer $TOKEN" | python3 -c "import sys,json; print(json.load(sys.stdin)['data']['id'])")

# 3. Poll until data.status == "ready"
curl -fsS "https://api.penfield.app/api/v2/exports/$JOB_ID" \
  -H "Authorization: Bearer $TOKEN"

# 4. Download the verified official Penfield export ZIP
curl -fsSL "https://api.penfield.app/api/v2/exports/$JOB_ID/download" \
  -H "Authorization: Bearer $TOKEN" -o penfield-export.zip
```

## Security & Integrity

- Streams downloads into an exclusive `0600` `.part` file in the destination directory, verifies `Content-Length`, checks ZIP CRC integrity (`testzip() is None`), validates `manifest.json` and JSONL payload records, and atomically promotes via `os.replace()`.
- Cleans up `.part` files on errors or `Ctrl-C`, never prunes older backups unless the new backup passes verification, scopes `--keep` rotation to backups from the same Penfield account (`source_tenant_id`/`source_user_id`), and exits non-zero if pruning fails.
- Strips `Authorization` / API key headers on cross-host redirects and rejects non-HTTPS download redirects.
- Redacts tokens, API keys, and signed URL query parameters from error output.

## Upgrading from v1.x

v2.0.0 switches from client-side endpoint crawling to Penfield's official `/api/v2/exports` backend with three breaking changes:

- **Output format:** Writes a single verified, `penfield-import`-compatible `.zip` archive (`penfield-backup-YYYYMMDD-HHMMSS.zip`) instead of a loose directory of `memories.json`, `artifacts/`, and `documents/`.
- **Default output directory:** Changed from `./penfield-backup` to `./penfield-backups`.
- **`--resume` removed:** Exports are now generated server-side and downloaded atomically, so client-side checkpointing is no longer needed.

## License

AGPL-3.0
