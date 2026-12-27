# Changelog

## 2.0.1 — 2026-12-27

### Added

- **PyPI & Homebrew packaging:** Added `pyproject.toml` exposing the `penfield-backup` console entry point (`penfield_backup:_cli_entry`) while keeping zero third-party runtime dependencies and full standalone `python3 penfield_backup.py` compatibility.
- **Cross-OS CI & OIDC PyPI publishing:** Added GitHub Actions workflows verifying wheel/sdist builds, clean-venv installs, and test suites across Ubuntu, Windows, and macOS (Python 3.10–3.13), plus automated Trusted Publishing to PyPI on GitHub Releases.
- **Installation docs:** Documented Homebrew (`brew install penfieldlabs/tap/penfield-backup`), `pipx`, `pip`, and standalone script installation and automation examples in `README.md`.

### Fixed

- **OAuth refresh deadline timeout on Windows:** Treat a socket timeout on a deadline-capped OAuth token refresh as `TimeoutExceededError` even when coarse OS timer granularity causes the socket timeout to fire slightly before `time.monotonic()` crosses the deadline.

## 2.0.0 — 2026-12-23

### Changed

- **Official `/api/v2/exports` backend:** Replaced the v1 endpoint-by-endpoint crawler and checkpoint system with Penfield's official asynchronous `/api/v2/exports` job workflow (`POST /api/v2/exports` → poll `GET /api/v2/exports/{id}` → download `GET /api/v2/exports/{id}/download`).
- **Official ZIP bundle output:** Produces a verified Penfield export `.zip` (with `manifest.json`) directly restorable with `penfield-import`. Default output directory is `./penfield-backups` with timestamped `penfield-backup-YYYYMMDD-HHMMSS.zip` filenames (or an exact `.zip` path via `-o`).
- **Zero external dependencies preserved:** Remains a single-file Python 3.8+ standard library script.

### Added

- **Headless API key authentication** for cron and CI via `--api-key-file` (POSIX `O_NOFOLLOW` + `fstat()` enforcement requiring matching UID and private permissions (0600 or 0400, no group/other access)) and `PENFIELD_API_KEY` environment variable, exchanging via `POST /api/v2/auth/token`.
- **Cron & rotation ergonomics:** `--keep N` (prunes older `penfield-backup-*.zip` files only after the new archive passes verification), `-q` / `--quiet` (silent stdout on success), `--timeout`, `--api-base`, and `--auth-base`.
- **Atomic, verified downloads:** Streams to an exclusive `0600` `.part` file, verifies `Content-Length` and ZIP CRC integrity (`testzip()` + `manifest.json`), atomically promotes via `os.replace()`, strips auth headers on cross-host redirects, refuses non-HTTPS redirects, and redacts secrets from error output.
- **Zero-dependency `unittest` suite** covering auth, redirect safety, truncation/corruption cleanup, rotation, quiet mode, and secret redaction.

## 1.0.1 — 2026-05-20

### Fixed

- Checkpoint no longer cleared when post-backup verification fails. Previously
  a failed verification would delete the checkpoint, forcing a full re-download
  on `--resume`.

### Added

- Test suite (61 tests covering all core logic).
- RELEASE_NOTES.md for consistency with other Penfield tools.

## 1.0.0 — 2026-04-03

Initial public release.

- OAuth 2.0 Device Code flow with Dynamic Client Registration and read-only scope
- Downloads all memories, artifacts, and documents
- Binary artifact support (base64 detection via API content_type or file extension)
- Token caching with automatic refresh (TokenManager handles mid-backup 401s)
- Checkpoint/resume: `--resume` flag picks up interrupted backups
- Post-backup verification (file counts vs expected)
- Exponential backoff retries on 5xx / network errors
- Progress bars and colored terminal output (`NO_COLOR` supported)
- Cross-platform: macOS, Linux, Windows 10+
- Zero dependencies — Python 3 standard library only
