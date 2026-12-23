# Penfield Backup v2.0.0

Lean, zero-dependency, cron-ready CLI backed by Penfield's official `/api/v2/exports` endpoint.

For one-off backups, use the web portal (`portal.penfield.app` → Export). Use `penfield-backup` for scheduled `cron` / `systemd` backups, headless automation, or CLI workflows. Every downloaded `.zip` is an official Penfield export bundle directly restorable with `penfield-import`.

## Highlights

- **Official `/api/v2/exports` workflow** — starts an export job, polls with bounded backoff, and downloads the official Penfield `.zip` archive
- **Flexible authentication** — read-only OAuth 2.0 Device Code flow by default (`0600` cache + auto-refresh), plus optional `--api-key-file` (private permissions (0600 or 0400, no group/other access) enforced) and `PENFIELD_API_KEY` for headless cron/CI
- **Safe atomic downloads** — streams into a `0600` `.part` file, verifies `Content-Length`, `ZipFile.testzip()`, and `manifest.json`, then atomically renames via `os.replace()`
- **Redirect & secret safety** — strips auth headers across host redirects, refuses non-HTTPS redirects, and redacts tokens/API keys from error output
- **Cron ergonomics** — timestamped `.zip` filenames, `--keep N` rotation (prunes only after verified success), `--quiet`, and `--timeout`
- **Zero dependencies** — single-file Python 3.8+ standard library script

## Upgrading from v1.x

- **Output format:** Now writes a verified, timestamped `penfield-import`-compatible `.zip` archive (`penfield-backup-YYYYMMDD-HHMMSS.zip`) instead of a loose folder (`memories.json`, `artifacts/`, `documents/`).
- **Default output directory:** Changed from `./penfield-backup` to `./penfield-backups`.
- **`--resume` removed:** Exports are generated server-side via `/api/v2/exports` and downloaded atomically, replacing client-side checkpointing.

## Requirements

- Python 3.8+
- A Penfield account

## License

AGPL-3.0
