# Penfield Backup v2.0.1

Packaging, distribution, and cross-platform reliability release for `penfield-backup`.

## What's New in v2.0.1

- **PyPI & Homebrew packaging** — added `pyproject.toml` and the `penfield-backup` CLI entry point so you can install via:
  - Homebrew: `brew install penfieldlabs/tap/penfield-backup`
  - `pipx`: `pipx install penfield-backup`
  - `pip`: `pip install penfield-backup`
  - Standalone script: `python3 penfield_backup.py` (still zero third-party runtime dependencies)
- **Automated cross-OS CI & OIDC publishing** — added GitHub Actions workflows testing Ubuntu, Windows, and macOS across Python 3.10–3.13, validating wheel/sdist metadata and clean-venv installs, and publishing releases to PyPI via Trusted Publishing.
- **Windows OAuth refresh deadline fix** — ensures a socket timeout during a deadline-capped OAuth token refresh consistently reports a timeout instead of falling back to an expired-auth error under Windows timer granularity.
- **Updated documentation** — expanded `README.md` with Homebrew, `pipx`, `pip`, and standalone script usage and automation examples.

## Core Highlights (v2.0.x)

- **Official `/api/v2/exports` workflow** — starts an export job, polls with bounded backoff, and downloads the official Penfield `.zip` archive directly restorable with `penfield-import`
- **Flexible authentication** — read-only OAuth 2.0 Device Code flow by default (`0600` cache + auto-refresh), plus optional `--api-key-file` (`0600`/`0400` permissions enforced on POSIX) and `PENFIELD_API_KEY` for headless cron/CI
- **Safe atomic downloads** — streams into a `0600` `.part` file, verifies `Content-Length`, `ZipFile.testzip()`, and `manifest.json`, then atomically renames via `os.replace()`
- **Redirect & secret safety** — strips auth headers across host redirects, refuses non-HTTPS redirects, and redacts tokens/API keys from error output
- **Cron ergonomics** — timestamped `.zip` filenames, `--keep N` rotation (prunes only after verified success), `--quiet`, and `--timeout`
- **Zero runtime dependencies** — Python 3.8+ standard library only

## Requirements

- Python 3.8+
- A Penfield account

## License

AGPL-3.0
