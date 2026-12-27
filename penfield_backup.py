#!/usr/bin/env python3
"""
Penfield Backup — Download a complete Penfield export archive in one command.

    python3 penfield_backup.py

No installs. No dependencies. Just Python 3.8+.

Backed by Penfield's official /api/v2/exports endpoint. Produces a verified
.zip export bundle directly restorable with penfield-import.
"""

from __future__ import annotations

import argparse
import contextlib
import errno
import hashlib
import http.client
import json
import math
import os
import re
import secrets
import socket
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
import zipfile
import zlib
from pathlib import Path
from typing import Any, Callable, Iterator

_fcntl: Any = None
try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - Windows
    pass

_msvcrt: Any = None
try:
    import msvcrt as _msvcrt
except ImportError:  # pragma: no cover - POSIX
    pass

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------
VERSION = "2.0.1"
DEFAULT_API_BASE = "https://api.penfield.app"
DEFAULT_AUTH_BASE = "https://auth.penfield.app"
SCOPES = "read offline_access"
USER_AGENT = f"PenfieldBackup/{VERSION} (Python)"

HTTP_TIMEOUT = 30  # seconds per HTTP request / socket read
DEFAULT_EXPORT_TIMEOUT = 600  # seconds total wait for export job
MAX_RETRIES = 3
MAX_REDIRECTS = 5
DEVICE_POLL_MAX = 300  # seconds — give up on device authorization after 5 minutes
CHUNK_SIZE = 65536  # 64 KiB streaming download chunks
MAX_API_KEY_FILE_BYTES = 16384
DEFAULT_OUTPUT_DIR = "penfield-backups"

_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_READY_STATUSES = frozenset({"ready", "completed", "complete", "succeeded"})
_FAILED_STATUSES = frozenset({"failed", "error", "cancelled", "canceled", "expired"})
_SAFE_JOB_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_BACKUP_FILENAME_RE = re.compile(
    r"^penfield-backup-(\d{8})-(\d{6})(?:-(\d+))?\.zip$"
)
_SENSITIVE_HEADERS = frozenset({"authorization", "x-api-key", "cookie"})
_SENSITIVE_QUERY_KEYS = frozenset(
    {
        "x-amz-signature",
        "x-amz-credential",
        "x-amz-security-token",
        "signature",
        "sig",
        "token",
        "access_token",
        "refresh_token",
        "api_key",
        "apikey",
        "key",
        "code",
        "secret",
    }
)

# ---------------------------------------------------------------------------
# Secret redaction
# ---------------------------------------------------------------------------
_BEARER_RE = re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{6,}")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b")
_KEY_TOKEN_RE = re.compile(r"\b(?:tm_p|pf_live|pf_test|pf_sk|pk_live|pk_test)[A-Za-z0-9_-]{8,}\b")
_URL_RE = re.compile(r"https?://[^\s'\"<>]+")

_REGISTERED_SECRETS: set[str] = set()


def register_secret(secret: str | None) -> None:
    """Register a runtime secret so it is always scrubbed from error messages."""
    if secret and len(secret) >= 4:
        _REGISTERED_SECRETS.add(secret)


def clear_registered_secrets() -> None:
    """Clear tracked runtime secrets (useful in tests)."""
    _REGISTERED_SECRETS.clear()


def _redact_url_query(match: re.Match[str]) -> str:
    url = match.group(0)
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return url
    if not parts.query:
        return url
    pairs = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    redacted_pairs = []
    changed = False
    for k, v in pairs:
        if k.lower() in _SENSITIVE_QUERY_KEYS or "sig" in k.lower() or "token" in k.lower():
            redacted_pairs.append((k, "REDACTED"))
            changed = True
        else:
            redacted_pairs.append((k, v))
    if not changed:
        return url
    new_query = urllib.parse.urlencode(redacted_pairs)
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, new_query, parts.fragment))


def redact_text(text: str, extra_secrets: tuple[str, ...] = ()) -> str:
    """Scrub registered secrets, bearer tokens, JWTs, API keys, and signed URL params."""
    out = str(text)
    all_secrets = list(_REGISTERED_SECRETS) + [s for s in extra_secrets if s and len(s) >= 4]
    # Replace longest secrets first to avoid partial leftovers
    for sec in sorted(set(all_secrets), key=len, reverse=True):
        if sec in out:
            out = out.replace(sec, "[REDACTED]")
    out = _BEARER_RE.sub(r"\1[REDACTED]", out)
    out = _JWT_RE.sub("[REDACTED]", out)
    out = _KEY_TOKEN_RE.sub("[REDACTED]", out)
    out = _URL_RE.sub(_redact_url_query, out)
    return out


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------
class BackupError(Exception):
    """Actionable failure during backup or authentication."""


class NetworkError(Exception):
    """Retriable network/transport error."""


class TimeoutExceededError(BackupError):
    """Raised when an operation exceeds its monotonic --timeout deadline."""


# ---------------------------------------------------------------------------
# Terminal output — respects NO_COLOR, non-TTY, and --quiet
# ---------------------------------------------------------------------------
if sys.platform == "win32":
    try:
        import ctypes

        _kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        _kernel32.SetConsoleMode(_kernel32.GetStdHandle(-11), 7)
    except Exception:
        pass


class Console:
    """Minimal stdout/stderr writer that respects --quiet and NO_COLOR."""

    def __init__(self, quiet: bool = False) -> None:
        self.quiet = quiet
        use_color = (
            not quiet
            and os.environ.get("NO_COLOR") is None
            and hasattr(sys.stdout, "isatty")
            and sys.stdout.isatty()
        )
        err_color = (
            os.environ.get("NO_COLOR") is None
            and hasattr(sys.stderr, "isatty")
            and sys.stderr.isatty()
        )
        self.blue = "\033[38;5;39m" if use_color else ""
        self.green = "\033[32m" if use_color else ""
        self.yellow = "\033[33m" if use_color else ""
        self.dim = "\033[2m" if use_color else ""
        self.bold = "\033[1m" if use_color else ""
        self.reset = "\033[0m" if use_color else ""
        self.err_red = "\033[31m" if err_color else ""
        self.err_reset = "\033[0m" if err_color else ""
        self._last_inline = False

    def banner(self) -> None:
        if self.quiet:
            return
        print(
            f"\n{self.blue}{self.bold}  Penfield Backup{self.reset} {self.dim}v{VERSION}{self.reset}\n"
            f"{self.dim}  Official /api/v2/exports CLI{self.reset}\n"
        )

    def info(self, msg: str) -> None:
        if self.quiet:
            return
        if self._last_inline:
            print()
            self._last_inline = False
        print(msg)

    def status(self, msg: str) -> None:
        if self.quiet:
            return
        if hasattr(sys.stdout, "isatty") and sys.stdout.isatty():
            sys.stdout.write(f"\r  {msg:<72}")
            sys.stdout.flush()
            self._last_inline = True
        else:
            print(f"  {msg}", flush=True)

    def finish_status(self, msg: str = "") -> None:
        if self.quiet:
            return
        if self._last_inline:
            if msg:
                sys.stdout.write(f"\r  {msg:<72}\n")
            else:
                sys.stdout.write("\n")
            sys.stdout.flush()
            self._last_inline = False
        elif msg:
            print(f"  {msg}")

    def error(self, msg: str) -> None:
        if self._last_inline and not self.quiet:
            print()
            self._last_inline = False
        safe = redact_text(msg)
        print(f"Error: {safe}", file=sys.stderr)


# ---------------------------------------------------------------------------
# URL & origin validation
# ---------------------------------------------------------------------------
def _default_port(scheme: str) -> int:
    return 443 if scheme == "https" else 80


def _url_origin(url: str) -> tuple[str, str, int]:
    parts = urllib.parse.urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    port = parts.port or _default_port(scheme)
    return scheme, host, port


def _is_loopback_host(hostname: str | None) -> bool:
    if not hostname:
        return False
    return hostname.lower() in _LOOPBACK_HOSTS


def validate_base_url(url: str, *, flag_name: str = "--api-base") -> str:
    """Validate and normalize an API or Auth base URL."""
    cleaned = url.strip()
    if not cleaned or any(ch in cleaned for ch in "\r\n\t "):
        raise BackupError(f"Invalid URL for {flag_name}: contains empty or control characters.")
    try:
        parts = urllib.parse.urlsplit(cleaned)
    except ValueError as exc:
        raise BackupError(f"Invalid URL for {flag_name}: {exc}") from exc

    scheme = parts.scheme.lower()
    host = parts.hostname
    if not host:
        raise BackupError(f"Invalid URL for {flag_name}: missing hostname.")
    if parts.username or parts.password:
        raise BackupError(f"Invalid URL for {flag_name}: embedded credentials are not allowed.")
    if parts.query or parts.fragment:
        raise BackupError(f"Invalid URL for {flag_name}: query strings and fragments are not allowed.")
    if scheme == "https":
        pass
    elif scheme == "http" and _is_loopback_host(host):
        pass
    else:
        raise BackupError(
            f"Refusing insecure URL for {flag_name}: HTTPS is required "
            "(http:// is only permitted for localhost/127.0.0.1)."
        )
    # Validate port range explicitly
    try:
        _ = parts.port
    except ValueError as exc:
        raise BackupError(f"Invalid port in {flag_name}: {exc}") from exc

    path = parts.path.rstrip("/")
    return urllib.parse.urlunsplit((scheme, parts.netloc, path, "", ""))


def validate_download_url(url: str, *, allow_local_http: bool = False) -> str:
    """Validate a download or redirect target URL (refuses HTTPS downgrade)."""
    cleaned = url.strip()
    if not cleaned or any(ord(ch) < 32 for ch in cleaned):
        raise BackupError("Refusing malformed download URL.")
    try:
        parts = urllib.parse.urlsplit(cleaned)
    except ValueError as exc:
        raise BackupError(f"Refusing malformed download URL: {exc}") from exc

    scheme = parts.scheme.lower()
    host = parts.hostname
    if not host:
        raise BackupError("Refusing download URL without hostname.")
    if parts.username or parts.password:
        raise BackupError("Refusing download URL with embedded credentials.")
    try:
        _ = parts.port
    except ValueError as exc:
        raise BackupError(f"Refusing download URL with invalid port: {exc}") from exc

    if scheme == "https":
        return cleaned
    if allow_local_http and scheme == "http" and _is_loopback_host(host):
        return cleaned
    raise BackupError(
        f"Refusing non-HTTPS download or redirect URL ({scheme}://{host})."
    )


# ---------------------------------------------------------------------------
# HTTP helpers — zero-dep stdlib with no-auto-redirect & safe header stripping
# ---------------------------------------------------------------------------
class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevent urllib from silently forwarding Authorization headers across redirects."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler())


def _make_request(
    url: str,
    method: str = "GET",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> urllib.request.Request:
    hdrs: dict[str, str] = {"User-Agent": USER_AGENT}
    if headers:
        hdrs.update(headers)
    return urllib.request.Request(url, data=body, headers=hdrs, method=method)


def _extract_error_message(data: Any, fallback: str = "") -> str:
    """Extract a readable error message from Penfield API error envelopes."""
    if isinstance(data, dict):
        err = data.get("error")
        if isinstance(err, dict):
            msg = err.get("message") or err.get("code")
            if msg:
                return str(msg)
        elif isinstance(err, str) and err:
            desc = data.get("error_description")
            return f"{err}: {desc}" if desc else err
        for key in ("detail", "message"):
            val = data.get(key)
            if isinstance(val, str) and val:
                return val
    elif isinstance(data, str) and data.strip():
        return data.strip()[:240]
    return fallback


def http_json(
    url: str,
    method: str = "GET",
    data: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    content_type: str = "application/json",
    timeout: float = HTTP_TIMEOUT,
) -> tuple[int, Any, dict[str, str]]:
    """Perform an HTTP request returning (status, parsed_json_or_text, response_headers)."""
    hdrs = dict(headers or {})
    body: bytes | None = None

    if data is not None:
        if content_type == "application/x-www-form-urlencoded":
            body = urllib.parse.urlencode(data).encode("utf-8")
        else:
            body = json.dumps(data).encode("utf-8")
        hdrs["Content-Type"] = content_type

    req = _make_request(url, method=method, body=body, headers=hdrs)

    try:
        with _NO_REDIRECT_OPENER.open(req, timeout=timeout) as resp:
            raw = resp.read(10 * 1024 * 1024)
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            try:
                return resp.status, json.loads(raw), resp_headers
            except (json.JSONDecodeError, ValueError):
                return resp.status, raw.decode("utf-8", errors="replace"), resp_headers
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read(10 * 1024 * 1024)
            resp_headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
            code = exc.code
        finally:
            exc.close()
        try:
            return code, json.loads(raw), resp_headers
        except (json.JSONDecodeError, ValueError):
            return code, raw.decode("utf-8", errors="replace"), resp_headers
    except urllib.error.URLError as exc:
        raise NetworkError(f"Network error: {redact_text(str(exc.reason))}") from exc
    except OSError as exc:
        raise NetworkError(f"Connection failed: {redact_text(str(exc))}") from exc


def http_json_retry(
    url: str,
    method: str = "GET",
    data: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    content_type: str = "application/json",
    retries: int = MAX_RETRIES,
    timeout: float = HTTP_TIMEOUT,
    deadline: float | None = None,
) -> tuple[int, Any, dict[str, str]]:
    """http_json with bounded exponential backoff on 5xx, 429, and network errors."""
    last_status = 0
    last_data: Any = {}
    last_headers: dict[str, str] = {}
    last_error: NetworkError | None = None

    for attempt in range(max(1, retries)):
        req_timeout = timeout
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutExceededError("Operation timed out before completing request.")
            req_timeout = min(timeout, remaining)
        try:
            status, resp_data, resp_headers = http_json(
                url,
                method=method,
                data=data,
                headers=headers,
                content_type=content_type,
                timeout=req_timeout,
            )
            if deadline is not None and time.monotonic() > deadline:
                raise TimeoutExceededError("Operation timed out waiting for server response.")
            if status < 500 and status != 429:
                return status, resp_data, resp_headers
            last_status, last_data, last_headers = status, resp_data, resp_headers
            last_error = None
        except NetworkError as exc:
            last_error = exc
            resp_headers = {}
            if deadline is not None and time.monotonic() >= deadline:
                raise TimeoutExceededError("Operation timed out after network error.") from exc

        if attempt < retries - 1:
            delay = float(2**attempt)
            retry_after = resp_headers.get("retry-after")
            if retry_after and retry_after.isdigit():
                delay = min(float(int(retry_after)), 30.0)
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or delay >= remaining:
                    raise TimeoutExceededError("Operation timed out during retry backoff.")
                time.sleep(min(delay, remaining))
            else:
                time.sleep(delay)

    if last_error is not None:
        raise BackupError(f"{last_error} (after {retries} attempts)")
    return last_status, last_data, last_headers


def _strip_sensitive_headers(headers: dict[str, str]) -> dict[str, str]:
    return {k: v for k, v in headers.items() if k.lower() not in _SENSITIVE_HEADERS}


def _open_with_safe_redirects(
    url: str,
    headers: dict[str, str] | None = None,
    timeout: float = HTTP_TIMEOUT,
    max_redirects: int = MAX_REDIRECTS,
) -> Any:
    """Open a GET stream, stripping auth headers on cross-origin redirects & refusing HTTP downgrades."""
    allow_local_http = urllib.parse.urlsplit(url).scheme.lower() == "http"
    current_url = validate_download_url(url, allow_local_http=allow_local_http)
    current_headers = dict(headers or {})

    for _ in range(max_redirects + 1):
        req = _make_request(current_url, method="GET", headers=current_headers)
        try:
            return _NO_REDIRECT_OPENER.open(req, timeout=timeout)
        except urllib.error.HTTPError as exc:
            if exc.code in (301, 302, 303, 307, 308):
                location = exc.headers.get("Location") if exc.headers else None
                exc.close()
                if not location:
                    raise BackupError(f"Download redirect ({exc.code}) missing Location header.")
                next_url = urllib.parse.urljoin(current_url, location.strip())
                next_url = validate_download_url(next_url, allow_local_http=allow_local_http)
                if _url_origin(next_url) != _url_origin(current_url):
                    current_headers = _strip_sensitive_headers(current_headers)
                current_url = next_url
                continue
            raise
    raise BackupError(f"Too many redirects while downloading export (max {max_redirects}).")


# ---------------------------------------------------------------------------
# Auth cache — ~/.config/penfield-backup/auth.json (0600, atomic write)
# ---------------------------------------------------------------------------
def _auth_path() -> Path:
    if sys.platform == "win32":
        base = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    return base / "penfield-backup" / "auth.json"


def _atomic_write_private_json(path: Path, payload: dict[str, Any]) -> None:
    """Atomically write JSON with 0600 permissions on POSIX."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        try:
            os.chmod(path.parent, 0o700)
        except OSError:
            pass

    tmp_path = path.parent / f".{path.name}.{secrets.token_hex(6)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(tmp_path), flags, 0o600)
    try:
        if os.name == "posix":
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = -1
            json.dump(payload, handle, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise


def load_auth(api_base: str = DEFAULT_API_BASE, auth_base: str = DEFAULT_AUTH_BASE) -> dict[str, Any]:
    """Load cached OAuth credentials matching api_base/auth_base (supports v1 flat format)."""
    p = _auth_path()
    if p.is_symlink() or not p.is_file():
        return {}
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return {}
    if not isinstance(raw, dict):
        return {}

    # v2 multi-origin format
    by_origin = raw.get("by_origin")
    if isinstance(by_origin, dict):
        entry = by_origin.get(api_base)
        if isinstance(entry, dict) and entry.get("auth_base", auth_base) == auth_base:
            return dict(entry)
        return {}

    # Backward-compatible v1 flat format (scoped strictly to default production origins)
    if api_base == DEFAULT_API_BASE and auth_base == DEFAULT_AUTH_BASE:
        return dict(raw)
    return {}


def save_auth(
    client_id: str,
    access_token: str,
    refresh_token: str | None,
    *,
    api_base: str = DEFAULT_API_BASE,
    auth_base: str = DEFAULT_AUTH_BASE,
) -> None:
    """Persist OAuth credentials atomically at 0600, scoped per API origin."""
    p = _auth_path()
    by_origin: dict[str, Any] = {}
    if p.exists():
        try:
            existing = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(existing, dict):
                if isinstance(existing.get("by_origin"), dict):
                    by_origin = dict(existing["by_origin"])
                elif "access_token" in existing or "client_id" in existing:
                    by_origin[DEFAULT_API_BASE] = {
                        "auth_base": DEFAULT_AUTH_BASE,
                        "client_id": existing.get("client_id"),
                        "access_token": existing.get("access_token"),
                        "refresh_token": existing.get("refresh_token"),
                        "saved_at": existing.get("saved_at"),
                    }
        except Exception:
            by_origin = {}

    by_origin[api_base] = {
        "auth_base": auth_base,
        "client_id": client_id,
        "access_token": access_token,
        "refresh_token": refresh_token,
        "saved_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    _atomic_write_private_json(p, {"version": 2, "by_origin": by_origin})


def clear_auth() -> bool:
    """Remove cached auth file. Returns True if a file existed."""
    p = _auth_path()
    try:
        p.unlink()
        return True
    except FileNotFoundError:
        return False


# ---------------------------------------------------------------------------
# API key file & env handling (safe single-open O_NOFOLLOW + fstat validation)
# ---------------------------------------------------------------------------
def _validate_api_key_value(raw: str, source: str) -> str:
    key = raw.strip()
    if not key:
        raise BackupError(f"API key from {source} is empty.")
    if any(ch in key for ch in "\r\n\t ") or any(ord(ch) < 32 for ch in key):
        raise BackupError(f"API key from {source} contains invalid whitespace or control characters.")
    register_secret(key)
    return key


def read_api_key_file(path: Path) -> str:
    """Read an API key from a private file, refusing symlinks, wrong UID, or open permissions."""
    if os.name == "posix":
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(str(path), flags)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise BackupError(f"Refusing symlink for --api-key-file: {path}") from exc
            if exc.errno == errno.ENOENT:
                raise BackupError(f"API key file not found: {path}") from exc
            raise BackupError(f"Could not open API key file {path}: {exc.strerror or exc}") from exc

        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise BackupError(f"Refusing non-regular file for --api-key-file: {path}")
            if st.st_uid != os.getuid():
                raise BackupError(
                    f"Refusing --api-key-file {path}: file must be owned by the current user."
                )
            mode = stat.S_IMODE(st.st_mode)
            if mode & 0o077:
                raise BackupError(
                    f"Refusing --api-key-file {path} with permissions {oct(mode)}: "
                    f"file must not be group- or world-accessible (run: chmod 600 {path})."
                )
            if st.st_size > MAX_API_KEY_FILE_BYTES:
                raise BackupError(f"API key file {path} is unexpectedly large.")
            with os.fdopen(fd, "r", encoding="utf-8") as handle:
                fd = -1
                content = handle.read(MAX_API_KEY_FILE_BYTES + 1)
        finally:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
    else:
        if path.is_symlink():
            raise BackupError(f"Refusing symlink for --api-key-file: {path}")
        if not path.is_file():
            raise BackupError(f"API key file not found: {path}")
        content = path.read_text(encoding="utf-8")

    return _validate_api_key_value(content, f"--api-key-file ({path})")


def exchange_api_key(
    api_base: str, api_key: str, *, deadline: float | None = None
) -> str:
    """Exchange a Penfield API key for a short-lived Bearer JWT via POST /api/v2/auth/token."""
    register_secret(api_key)
    status, data, _ = http_json_retry(
        f"{api_base}/api/v2/auth/token",
        method="POST",
        headers={"Authorization": f"Bearer {api_key}"},
        deadline=deadline,
    )
    if status != 200 or not isinstance(data, dict):
        detail = _extract_error_message(data, f"HTTP {status}")
        raise BackupError(f"API key authentication failed ({status}): {detail}")

    payload = data.get("data") if isinstance(data.get("data"), dict) else data
    token = payload.get("access_token") if isinstance(payload, dict) else None
    if not isinstance(token, str) or not token.strip():
        raise BackupError("API key exchange succeeded but returned no access_token.")
    register_secret(token)
    return token


# ---------------------------------------------------------------------------
# OAuth 2.0 Device Code Flow + Token Refresh
# ---------------------------------------------------------------------------
def register_client(auth_base: str) -> str:
    """Register a dynamic OAuth client (RFC 7591). Returns client_id."""
    status, data, _ = http_json_retry(
        f"{auth_base}/oauth/register",
        method="POST",
        data={
            "client_name": "Penfield Backup",
            "grant_types": ["urn:ietf:params:oauth:grant-type:device_code", "refresh_token"],
            "redirect_uris": ["http://localhost/callback"],
            "token_endpoint_auth_method": "none",
            "scope": SCOPES,
        },
    )
    if status >= 400 or not isinstance(data, dict) or not data.get("client_id"):
        detail = _extract_error_message(data, f"HTTP {status}")
        raise BackupError(f"OAuth client registration failed ({status}): {detail}")
    return str(data["client_id"])


def try_refresh(
    auth_base: str,
    client_id: str,
    refresh_token: str,
    *,
    deadline: float | None = None,
) -> tuple[str, str] | None:
    """Attempt to refresh an OAuth access token. Returns (access_token, refresh_token) or None."""
    register_secret(refresh_token)
    req_timeout = float(HTTP_TIMEOUT)
    capped_by_deadline = False
    if deadline is not None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutExceededError("Operation timed out before token refresh.")
        if remaining <= req_timeout:
            req_timeout = remaining
            capped_by_deadline = True
    try:
        status, tok, _ = http_json(
            f"{auth_base}/oauth/token",
            method="POST",
            data={
                "grant_type": "refresh_token",
                "refresh_token": refresh_token,
                "client_id": client_id,
            },
            content_type="application/x-www-form-urlencoded",
            timeout=req_timeout,
        )
    except NetworkError as exc:
        cause = exc.__cause__
        is_socket_timeout = isinstance(cause, (TimeoutError, socket.timeout)) or (
            isinstance(cause, urllib.error.URLError)
            and isinstance(cause.reason, (TimeoutError, socket.timeout))
        )
        if deadline is not None and (
            time.monotonic() >= deadline or (capped_by_deadline and is_socket_timeout)
        ):
            raise TimeoutExceededError("Operation timed out during token refresh.") from exc
        return None

    if deadline is not None and time.monotonic() > deadline:
        raise TimeoutExceededError("Operation timed out during token refresh.")

    if status == 200 and isinstance(tok, dict):
        raw_access = tok.get("access_token")
        if isinstance(raw_access, str) and raw_access.strip():
            raw_refresh = tok.get("refresh_token")
            new_refresh = raw_refresh if isinstance(raw_refresh, str) and raw_refresh else refresh_token
            register_secret(raw_access)
            register_secret(new_refresh)
            return raw_access, new_refresh
    return None


def device_code_flow(
    auth_base: str,
    client_id: str,
    console: Console,
    *,
    allow_reregister: bool = False,
) -> tuple[str, str, str | None]:
    """Run OAuth 2.0 Device Authorization Grant. Returns (client_id, access_token, refresh_token)."""
    status, data, _ = http_json_retry(
        f"{auth_base}/oauth/device_authorization",
        method="POST",
        data={"client_id": client_id, "scope": SCOPES},
        content_type="application/x-www-form-urlencoded",
    )
    if status == 401 and allow_reregister:
        client_id = register_client(auth_base)
        status, data, _ = http_json_retry(
            f"{auth_base}/oauth/device_authorization",
            method="POST",
            data={"client_id": client_id, "scope": SCOPES},
            content_type="application/x-www-form-urlencoded",
        )

    if status >= 400 or not isinstance(data, dict):
        detail = _extract_error_message(data, f"HTTP {status}")
        raise BackupError(f"Device authorization failed ({status}): {detail}")

    user_code = data.get("user_code")
    verification_uri = data.get("verification_uri_complete") or data.get("verification_uri")
    device_code = data.get("device_code")
    if not (
        isinstance(user_code, str)
        and isinstance(verification_uri, str)
        and isinstance(device_code, str)
    ):
        raise BackupError("Device authorization response missing required fields.")

    register_secret(device_code)
    interval = max(1, int(data.get("interval", 5) or 5))
    expires_in = max(1, int(data.get("expires_in", DEVICE_POLL_MAX) or DEVICE_POLL_MAX))
    expires_at = time.monotonic() + min(expires_in, DEVICE_POLL_MAX)

    console.info(f"  {console.bold}Open this URL and enter the code:{console.reset}\n")
    console.info(f"  {console.blue}{verification_uri}{console.reset}")
    console.info(f"  Code: {console.bold}{console.blue}{user_code}{console.reset}\n")

    try:
        if webbrowser.open(verification_uri):
            console.info(f"  {console.dim}(Opened in your browser){console.reset}")
    except Exception:
        pass

    console.status("Waiting for authorization...")

    while True:
        if time.monotonic() + interval > expires_at:
            break
        time.sleep(float(interval))
        remaining = expires_at - time.monotonic()
        if remaining <= 0:
            break
        try:
            poll_status, tok, _ = http_json(
                f"{auth_base}/oauth/token",
                method="POST",
                data={
                    "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                    "device_code": device_code,
                    "client_id": client_id,
                },
                content_type="application/x-www-form-urlencoded",
                timeout=min(float(HTTP_TIMEOUT), remaining),
            )
        except NetworkError:
            # RFC 8628 §3.5: increase polling interval on connection timeout / network errors
            interval = min(interval + 5, 60)
            continue

        if poll_status == 200 and isinstance(tok, dict) and isinstance(tok.get("access_token"), str):
            access = tok["access_token"]
            refresh = tok.get("refresh_token") if isinstance(tok.get("refresh_token"), str) else None
            register_secret(access)
            register_secret(refresh)
            console.finish_status(f"{console.green}Authorized{console.reset}")
            return client_id, access, refresh

        err = tok.get("error", "") if isinstance(tok, dict) else ""
        if err == "authorization_pending":
            continue
        if err == "slow_down":
            interval += 5
            continue
        if err == "expired_token":
            raise BackupError("Device code expired. Please run again.")
        if err == "access_denied":
            raise BackupError("Authorization denied by user.")
        if err:
            desc = tok.get("error_description", "") if isinstance(tok, dict) else ""
            raise BackupError(f"Authorization error: {err}" + (f" — {desc}" if desc else ""))

    raise BackupError("Authorization timed out. Please run again.")


# ---------------------------------------------------------------------------
# Authenticated session — handles API key exchange OR OAuth auto-refresh
# ---------------------------------------------------------------------------
class AuthSession:
    """Provides valid Bearer tokens and refreshes/re-exchanges transparently on 401."""

    def __init__(
        self,
        *,
        api_base: str,
        auth_base: str,
        access_token: str,
        refresh_token: str | None = None,
        client_id: str | None = None,
        api_key: str | None = None,
        auth_mode: str = "oauth",
    ) -> None:
        self.api_base = api_base
        self.auth_base = auth_base
        self.access_token = access_token
        self.refresh_token = refresh_token
        self.client_id = client_id
        self.api_key = api_key
        self.auth_mode = auth_mode
        register_secret(access_token)
        register_secret(refresh_token)
        register_secret(api_key)

    def auth_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.access_token}"}

    def refresh_credentials(self, *, deadline: float | None = None) -> bool:
        """Try to obtain a fresh Bearer token on 401."""
        if deadline is not None and time.monotonic() >= deadline:
            raise TimeoutExceededError("Operation timed out before token refresh.")

        if self.auth_mode == "api_key" and self.api_key:
            try:
                self.access_token = exchange_api_key(
                    self.api_base, self.api_key, deadline=deadline
                )
                return True
            except TimeoutExceededError:
                raise
            except BackupError:
                return False

        if self.refresh_token and self.client_id:
            result = try_refresh(
                self.auth_base, self.client_id, self.refresh_token, deadline=deadline
            )
            if result:
                self.access_token, self.refresh_token = result
                save_auth(
                    self.client_id,
                    self.access_token,
                    self.refresh_token,
                    api_base=self.api_base,
                    auth_base=self.auth_base,
                )
                return True
        return False

    def api_request(
        self,
        method: str,
        path: str,
        *,
        data: dict[str, Any] | None = None,
        retries: int = MAX_RETRIES,
        timeout: float = HTTP_TIMEOUT,
        deadline: float | None = None,
    ) -> tuple[int, Any, dict[str, str]]:
        """Authenticated API JSON call with single transparent refresh on 401."""
        url = f"{self.api_base}{path}"
        status, resp_data, resp_headers = http_json_retry(
            url,
            method=method,
            data=data,
            headers=self.auth_headers(),
            retries=retries,
            timeout=timeout,
            deadline=deadline,
        )
        if status == 401:
            if deadline is not None and time.monotonic() >= deadline:
                raise TimeoutExceededError("Operation timed out before token refresh.")
            if self.refresh_credentials(deadline=deadline):
                status, resp_data, resp_headers = http_json_retry(
                    url,
                    method=method,
                    data=data,
                    headers=self.auth_headers(),
                    retries=retries,
                    timeout=timeout,
                    deadline=deadline,
                )
        return status, resp_data, resp_headers


def _is_interactive() -> bool:
    return (
        hasattr(sys.stdin, "isatty")
        and sys.stdin.isatty()
        and hasattr(sys.stdout, "isatty")
        and sys.stdout.isatty()
    )


def interactive_oauth_login(
    *,
    api_base: str,
    auth_base: str,
    cached_client_id: str | None,
    console: Console,
) -> AuthSession:
    """Run interactive OAuth Device Code flow and persist credentials."""
    console.info(f"  {console.bold}Authorization required{console.reset}")
    used_cached_client = isinstance(cached_client_id, str) and bool(cached_client_id)
    if used_cached_client:
        client_id = str(cached_client_id)
    else:
        console.status("Registering OAuth client...")
        client_id = register_client(auth_base)
        console.finish_status(f"{console.green}Registered OAuth client{console.reset}")

    client_id, access_token, refresh_token = device_code_flow(
        auth_base,
        client_id,
        console,
        allow_reregister=used_cached_client,
    )
    save_auth(
        client_id,
        access_token,
        refresh_token,
        api_base=api_base,
        auth_base=auth_base,
    )
    return AuthSession(
        api_base=api_base,
        auth_base=auth_base,
        access_token=access_token,
        refresh_token=refresh_token,
        client_id=client_id,
        auth_mode="oauth",
    )


def authenticate(
    *,
    api_base: str,
    auth_base: str,
    api_key_file: Path | None,
    console: Console,
    quiet: bool = False,
) -> AuthSession:
    """Resolve auth using strict precedence: --api-key-file > PENFIELD_API_KEY > OAuth cache/login."""
    # 1. --api-key-file
    if api_key_file is not None:
        api_key = read_api_key_file(api_key_file)
        console.status("Authenticating with API key file...")
        access_token = exchange_api_key(api_base, api_key)
        console.finish_status(f"{console.green}Authenticated (API key file){console.reset}")
        return AuthSession(
            api_base=api_base,
            auth_base=auth_base,
            access_token=access_token,
            api_key=api_key,
            auth_mode="api_key",
        )

    # 2. PENFIELD_API_KEY environment variable
    env_key = os.environ.get("PENFIELD_API_KEY")
    if env_key is not None and env_key.strip():
        api_key = _validate_api_key_value(env_key, "PENFIELD_API_KEY")
        console.status("Authenticating with PENFIELD_API_KEY...")
        access_token = exchange_api_key(api_base, api_key)
        console.finish_status(f"{console.green}Authenticated (PENFIELD_API_KEY){console.reset}")
        return AuthSession(
            api_base=api_base,
            auth_base=auth_base,
            access_token=access_token,
            api_key=api_key,
            auth_mode="api_key",
        )

    # 3. Cached OAuth token (or refresh)
    cached = load_auth(api_base=api_base, auth_base=auth_base)
    cached_access = cached.get("access_token")
    cached_refresh = cached.get("refresh_token")
    cached_client_id = cached.get("client_id")

    if isinstance(cached_access, str) and cached_access.strip():
        return AuthSession(
            api_base=api_base,
            auth_base=auth_base,
            access_token=cached_access,
            refresh_token=cached_refresh if isinstance(cached_refresh, str) else None,
            client_id=cached_client_id if isinstance(cached_client_id, str) else None,
            auth_mode="oauth",
        )

    if isinstance(cached_refresh, str) and isinstance(cached_client_id, str):
        refreshed = try_refresh(auth_base, cached_client_id, cached_refresh)
        if refreshed:
            access_token, refresh_token = refreshed
            save_auth(
                cached_client_id,
                access_token,
                refresh_token,
                api_base=api_base,
                auth_base=auth_base,
            )
            return AuthSession(
                api_base=api_base,
                auth_base=auth_base,
                access_token=access_token,
                refresh_token=refresh_token,
                client_id=cached_client_id,
                auth_mode="oauth",
            )

    # 4. Interactive OAuth Device Code flow (only if interactive & not --quiet)
    if quiet or not _is_interactive():
        raise BackupError(
            "Not authenticated and cannot start interactive browser login in non-interactive "
            "or quiet mode. Run 'python3 penfield_backup.py' interactively once to sign in, "
            "or set PENFIELD_API_KEY / --api-key-file for unattended backups."
        )

    return interactive_oauth_login(
        api_base=api_base,
        auth_base=auth_base,
        cached_client_id=cached_client_id if isinstance(cached_client_id, str) else None,
        console=console,
    )


# ---------------------------------------------------------------------------
# Official /api/v2/exports workflow
# ---------------------------------------------------------------------------
def _unwrap_data(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        return {}
    inner = payload.get("data")
    if isinstance(inner, dict):
        return inner
    return payload


def validate_timeout(timeout: float) -> float:
    """Validate that --timeout is a finite positive number."""
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout):
        raise BackupError("--timeout must be a finite number greater than 0.")
    if timeout <= 0:
        raise BackupError("--timeout must be a finite number greater than 0.")
    return float(timeout)


def _validate_job_id(raw_id: Any) -> str:
    if not isinstance(raw_id, str) or not _SAFE_JOB_ID_RE.match(raw_id) or raw_id in (".", ".."):
        raise BackupError("Export endpoint returned an invalid or missing job id.")
    return raw_id


def create_export_job(session: AuthSession) -> dict[str, Any]:
    """Trigger a new Penfield export job via POST /api/v2/exports."""
    status, data, _ = session.api_request("POST", "/api/v2/exports")
    if status == 401:
        raise BackupError(
            "Authentication expired or rejected (401). Run 'python3 penfield_backup.py --logout' "
            "and sign in again, or check your API key."
        )
    if status not in (200, 201, 202):
        detail = _extract_error_message(data, f"HTTP {status}")
        raise BackupError(f"Failed to start export job ({status}): {detail}")

    job = _unwrap_data(data)
    _validate_job_id(job.get("id"))
    return job


def poll_export_job(
    session: AuthSession,
    job: dict[str, Any],
    *,
    timeout: float,
    console: Console,
) -> dict[str, Any]:
    """Poll GET /api/v2/exports/{id} with bounded backoff until ready, failed, or timed out."""
    timeout = validate_timeout(timeout)
    job_id = _validate_job_id(job.get("id"))
    deadline = time.monotonic() + timeout
    delay = 1.0
    current = dict(job)
    current["id"] = job_id

    while True:
        state = str(current.get("status", "")).strip().lower()
        phase = str(current.get("current_phase") or state or "processing")
        pct = current.get("progress_pct")

        if state in _READY_STATUSES:
            console.finish_status(f"{console.green}Export ready{console.reset}")
            return current

        if state in _FAILED_STATUSES:
            err_msg = current.get("error_message") or f"export entered '{state}' state"
            raise BackupError(f"Export job {job_id} failed: {err_msg}")

        pct_text = f" ({pct}%)" if isinstance(pct, (int, float)) else ""
        console.status(f"Preparing export: {phase}{pct_text}...")

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise BackupError(
                f"Export job {job_id} timed out after {timeout:g}s (last status: {state or 'unknown'})."
            )

        sleep_for = min(delay, remaining)
        time.sleep(sleep_for)
        delay = min(delay * 1.5, 5.0)

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise BackupError(
                f"Export job {job_id} timed out after {timeout:g}s (last status: {state or 'unknown'})."
            )

        req_timeout = min(float(HTTP_TIMEOUT), remaining)
        try:
            status, data, _ = session.api_request(
                "GET",
                f"/api/v2/exports/{job_id}",
                timeout=req_timeout,
                deadline=deadline,
            )
        except TimeoutExceededError as exc:
            raise BackupError(
                f"Export job {job_id} timed out after {timeout:g}s (last status: {state or 'unknown'})."
            ) from exc

        if time.monotonic() > deadline:
            raise BackupError(
                f"Export job {job_id} timed out after {timeout:g}s (last status: {state or 'unknown'})."
            )
        if status == 401:
            raise BackupError("Authentication expired while polling export status (401).")
        if status != 200:
            detail = _extract_error_message(data, f"HTTP {status}")
            raise BackupError(f"Failed to check export status ({status}): {detail}")

        polled = _unwrap_data(data)
        if not polled:
            raise BackupError(f"Unexpected empty status response for export job {job_id}.")

        polled_id = polled.get("id")
        if polled_id is None:
            polled = dict(polled)
            polled["id"] = job_id
        elif not isinstance(polled_id, str) or polled_id != job_id:
            raise BackupError(
                f"Export status response returned mismatched job id ({polled_id!r}, expected {job_id!r})."
            )
        current = polled


_MANIFEST_PAYLOAD_SECTIONS = ("memories", "relationships", "contexts", "artifacts", "documents")
_MAX_ZIP_RECORD_BYTES = 16 * 1024 * 1024
_MEMORY_CONTENT_LIMIT = 10_000
_SCHEMA_VERSION_RE = re.compile(r"1\.\d+(?:\.\d+)?")
_UUID_TEXT_RE = re.compile(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}")
_MEMORY_TYPES = frozenset(
    {
        "fact",
        "insight",
        "conversation",
        "correction",
        "reference",
        "task",
        "checkpoint",
        "identity_core",
        "personality_trait",
        "relationship",
        "strategy",
    }
)
_SOURCE_TYPES = frozenset(
    {
        "direct_input",
        "document_upload",
        "web_scrape",
        "api_import",
        "conversation",
        "reflection",
        "checkpoint",
        "checkpoint_recall",
    }
)
_DIRECTION_TYPES = frozenset({"DIRECTED", "BIDIRECTIONAL", "INVERSE_PAIRED"})
_WINDOWS_RESERVED = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        "COM1",
        "COM2",
        "COM3",
        "COM4",
        "COM5",
        "COM6",
        "COM7",
        "COM8",
        "COM9",
        "LPT1",
        "LPT2",
        "LPT3",
        "LPT4",
        "LPT5",
        "LPT6",
        "LPT7",
        "LPT8",
        "LPT9",
    }
)


def _validate_archive_path(name: str) -> bool:
    """Mirror penfield_import._validate_path() safety checks."""
    if "\x00" in name or ":" in name:
        return False
    if len(name.encode("utf-8")) > 1024:
        return False
    normalized = name.replace("\\", "/")
    segments = [s for s in normalized.split("/") if s]
    for segment in segments:
        if segment == "..":
            return False
        base = segment.split(".")[0].rstrip(" ").upper()
        if base in _WINDOWS_RESERVED:
            return False
    return True


def _normalize_tag(tag: str) -> str:
    allowed = re.sub(r"[^a-z0-9-]", "", tag.lower().replace(" ", "-").replace("_", "-"))
    return re.sub(r"-{2,}", "-", allowed)


def _zip_document_entry(source_id: str, filename: str) -> str:
    extension = filename.rpartition(".")[2] if "." in filename else ""
    return f"documents/{source_id}/original" + (f".{extension}" if extension else "")


def _read_strict_zip_json(data: bytes) -> Any:
    """Parse UTF-8 JSON rejecting duplicate object keys and NaN/Infinity constants."""

    def unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        record: dict[str, Any] = {}
        for key, value in pairs:
            if key in record:
                raise ValueError(f"duplicate JSON field {key!r}")
            record[key] = value
        return record

    def invalid_number(value: str) -> Any:
        raise ValueError(f"invalid JSON number {value}")

    return json.loads(
        data.decode("utf-8"),
        object_pairs_hook=unique_keys,
        parse_constant=invalid_number,
    )


def _iter_zip_records(zf: zipfile.ZipFile, section: str) -> Iterator[tuple[int, dict[str, Any]]]:
    """Stream `<section>.jsonl` enforcing the 16 MiB line limit and strict JSON object parsing."""
    with zf.open(f"{section}.jsonl", "r") as stream:
        limit = _MAX_ZIP_RECORD_BYTES
        lines = iter(lambda: stream.readline(limit + 1), b"")
        for line_number, line in enumerate(lines, start=1):
            if len(line) > limit:
                raise BackupError(f"{section}.jsonl line {line_number} exceeds {limit} bytes.")
            if not line.strip():
                continue
            try:
                rec = _read_strict_zip_json(line)
                if not isinstance(rec, dict):
                    raise ValueError("expected a JSON object")
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
                raise BackupError(f"{section}.jsonl line {line_number}: {exc}") from exc
            yield line_number, rec


def _validate_zip_record(section: str, rec: dict[str, Any]) -> str:
    """Validate a single JSONL record identically to penfield_import 2.0.1."""
    required: dict[str, tuple[str, ...]] = {
        "memories": ("id", "content"),
        "relationships": ("id", "from_id", "to_id", "relationship_type"),
        "contexts": ("id", "name"),
        "artifacts": ("path",),
        "documents": ("id", "filename"),
    }
    for key in required[section]:
        if not isinstance(rec.get(key), str) or (key != "content" and not rec[key].strip()):
            raise ValueError(f"invalid or missing {key}")

    for key in ("memory_ids", "tags"):
        if rec.get(key) is not None and not (
            isinstance(rec[key], list) and all(isinstance(v, str) for v in rec[key])
        ):
            raise ValueError(f"invalid {key}")

    for key in (
        "memory_type",
        "source_type",
        "direction_type",
        "inverse_type",
        "description",
        "content_type",
    ):
        if rec.get(key) is not None and not isinstance(rec[key], str):
            raise ValueError(f"invalid {key}")

    for key in ("confidence", "importance", "strength"):
        if rec.get(key) is not None and (
            type(rec[key]) not in (int, float) or not 0 <= rec[key] <= 1
        ):
            raise ValueError(f"invalid {key}; expected a number from 0 to 1")

    for key, allowed in (
        ("memory_type", _MEMORY_TYPES),
        ("source_type", _SOURCE_TYPES),
        ("direction_type", _DIRECTION_TYPES),
    ):
        if rec.get(key) is not None and rec[key] not in allowed:
            raise ValueError(f"unsupported {key}: {rec[key]!r}")

    if section == "memories" and rec.get("memory_type") != "identity_core":
        if not 1 <= len(rec["content"]) <= _MEMORY_CONTENT_LIMIT:
            raise ValueError("memory content outside the 1-10,000 character limit")
        tags = rec.get("tags") or []
        if len(tags) > 10 or any(not 1 <= len(_normalize_tag(tag)) <= 50 for tag in tags):
            raise ValueError("invalid tags (maximum 10, each 1-50 normalized characters)")

    if section == "relationships":
        left, right = rec["from_id"], rec["to_id"]
        if left == right or (_UUID_TEXT_RE.fullmatch(left) and left.lower() == right.lower()):
            raise ValueError("self-relationships cannot be restored")
        if "traversal_properties" in rec and not isinstance(rec["traversal_properties"], dict):
            raise ValueError("invalid traversal_properties; expected an object")

    if rec.get("direction_type") == "INVERSE_PAIRED" and not rec.get("inverse_type"):
        raise ValueError("inverse_type required for INVERSE_PAIRED")

    if section == "contexts" and "memory_count" in rec and (
        type(rec["memory_count"]) is not int
        or rec["memory_count"] != len(rec.get("memory_ids") or [])
    ):
        raise ValueError("memory_count does not match memory_ids")

    for key in ("metadata", "checkpoint_metadata", "evidence"):
        if rec.get(key) is not None and not isinstance(rec[key], dict):
            raise ValueError(f"invalid {key}")

    for field_name in ("size_bytes", "file_size"):
        if field_name in rec and (type(rec[field_name]) is not int or rec[field_name] < 0):
            raise ValueError(f"invalid {field_name}")

    if section == "artifacts":
        if not _validate_archive_path(rec["path"]):
            raise ValueError("invalid path")

    if section == "documents":
        for key in ("filename", "id"):
            if "/" in rec[key] or "\\" in rec[key] or not _validate_archive_path(rec[key]):
                raise ValueError(f"invalid {key}")
        if "mime_type" in rec and (
            not isinstance(rec["mime_type"], str)
            or any(c in rec["mime_type"] for c in "\r\n")
        ):
            raise ValueError("invalid mime_type")

    return rec["path" if section == "artifacts" else "id"]


def _manifest_account_identity(manifest: Any) -> tuple[str, str] | None:
    """Extract canonical (tenant_id, user_id) scope from an export manifest.json."""
    if not isinstance(manifest, dict):
        return None
    tenant = manifest.get("source_tenant_id") or manifest.get("tenant_id")
    user = (
        manifest.get("source_user_id")
        or manifest.get("user_id")
        or manifest.get("account_id")
    )
    tenant_str = tenant.strip() if isinstance(tenant, str) and tenant.strip() else ""
    user_str = user.strip() if isinstance(user, str) and user.strip() else ""
    if not tenant_str and not user_str:
        return None
    return (tenant_str, user_str)


def _read_archive_account_identity(zip_path: Path) -> tuple[str, str] | None:
    """Read account identity from an existing archive's manifest.json, or None if unavailable."""
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            if "manifest.json" not in zf.namelist():
                return None
            info = zf.getinfo("manifest.json")
            if info.file_size > _MAX_ZIP_RECORD_BYTES:
                return None
            manifest = _read_strict_zip_json(zf.read("manifest.json"))
            return _manifest_account_identity(manifest)
    except (
        zipfile.BadZipFile,
        zlib.error,
        RuntimeError,
        NotImplementedError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        ValueError,
        OSError,
    ):
        return None


def verify_export_zip(zip_path: Path) -> dict[str, Any]:
    """Verify export ZIP matches penfield-import 2.0.1 archive contract before promotion/rotation."""
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            infolist = zf.infolist()
            if not infolist:
                raise BackupError("Downloaded ZIP archive is empty.")
            names = {info.filename for info in infolist}
            if len(names) != len(infolist):
                raise BackupError("Downloaded ZIP archive contains duplicate member names.")
            if "manifest.json" not in names:
                raise BackupError("Downloaded ZIP archive is missing manifest.json.")
            if zf.getinfo("manifest.json").file_size > _MAX_ZIP_RECORD_BYTES:
                raise BackupError("Export manifest.json exceeds the 16 MiB record size limit.")
            try:
                manifest = _read_strict_zip_json(zf.read("manifest.json"))
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
                raise BackupError(f"Export manifest.json is not valid UTF-8 JSON: {exc}") from exc
            if not isinstance(manifest, dict):
                raise BackupError("Export manifest.json must be a JSON object.")

            version = manifest.get("schema_version")
            if not isinstance(version, str) or not _SCHEMA_VERSION_RE.fullmatch(version):
                raise BackupError(
                    f"Unsupported export schema_version: {version!r} (expected 1.x)."
                )
            counts = manifest.get("counts")
            if not isinstance(counts, dict):
                raise BackupError("Export manifest.json is missing counts.")
            source_tenant_id = manifest.get("source_tenant_id")
            if not isinstance(source_tenant_id, str) or not source_tenant_id:
                raise BackupError("Export manifest.json is missing source_tenant_id.")

            for section in _MANIFEST_PAYLOAD_SECTIONS:
                if f"{section}.jsonl" not in names:
                    raise BackupError(
                        f"Downloaded ZIP archive is missing required file: {section}.jsonl"
                    )

            memory_keys: set[str] = set()
            uuid_keys: set[str] = set()
            for section in _MANIFEST_PAYLOAD_SECTIONS:
                seen: set[str] = set()
                for line_no, record in _iter_zip_records(zf, section):
                    try:
                        key = _validate_zip_record(section, record)
                        if key in seen or (section == "contexts" and key in memory_keys):
                            raise ValueError(f"duplicate source key {key!r}")
                        seen.add(key)
                        if section in ("contexts", "memories") and _UUID_TEXT_RE.fullmatch(key):
                            lower_uuid = key.lower()
                            if lower_uuid in uuid_keys:
                                raise ValueError(f"duplicate UUID source key {key!r}")
                            uuid_keys.add(lower_uuid)
                        if section in ("artifacts", "documents"):
                            if section == "artifacts":
                                entry = "artifacts" + key
                            else:
                                entry = _zip_document_entry(key, record["filename"])
                            if entry not in names:
                                raise ValueError(f"missing blob {entry!r}")
                            size = zf.getinfo(entry).file_size
                            for field_name in ("size_bytes", "file_size"):
                                if field_name in record and record[field_name] != size:
                                    raise ValueError(f"{field_name} does not match {entry!r}")
                            if "sha256" in record:
                                digest = hashlib.sha256()
                                with zf.open(entry, "r") as blob:
                                    for chunk in iter(lambda: blob.read(1024 * 1024), b""):
                                        digest.update(chunk)
                                if (
                                    not isinstance(record["sha256"], str)
                                    or record["sha256"].lower() != digest.hexdigest()
                                ):
                                    raise ValueError(f"sha256 does not match {entry!r}")
                    except ValueError as exc:
                        raise BackupError(f"{section}.jsonl line {line_no}: {exc}") from exc

                if section == "memories":
                    memory_keys = seen

                expected_count = counts.get(section)
                if type(expected_count) is not int or expected_count < 0:
                    raise BackupError(
                        f"Export manifest.json has invalid or missing count for {section!r}."
                    )
                if len(seen) != expected_count:
                    raise BackupError(
                        f"Count mismatch in {section}.jsonl: manifest declares "
                        f"{expected_count}, file has {len(seen)} record(s)."
                    )

            bad_member = zf.testzip()
            if bad_member is not None:
                raise BackupError(f"Corrupt ZIP archive (CRC check failed on {bad_member}).")
            return manifest
    except (zipfile.BadZipFile, zlib.error, RuntimeError, NotImplementedError, OSError) as exc:
        raise BackupError(f"Downloaded file is not a valid ZIP archive: {exc}") from exc


def _resolve_download_url(api_base: str, job: dict[str, Any]) -> tuple[str, bool]:
    """Return (download_url, send_auth_headers)."""
    job_id = _validate_job_id(job.get("id"))
    raw_url = job.get("download_url")
    allow_local_http = urllib.parse.urlsplit(api_base).scheme.lower() == "http"
    if isinstance(raw_url, str) and raw_url.strip():
        resolved = urllib.parse.urljoin(f"{api_base}/", raw_url.strip())
        validated = validate_download_url(resolved, allow_local_http=allow_local_http)
        same_origin = _url_origin(validated) == _url_origin(api_base)
        return validated, same_origin
    return f"{api_base}/api/v2/exports/{job_id}/download", True


@contextlib.contextmanager
def directory_lock(lock_dir: Path) -> Iterator[None]:
    """Serialize backup publication and --keep rotation across concurrent processes."""
    lock_dir.mkdir(parents=True, exist_ok=True)
    lock_path = lock_dir / ".penfield-backup.lock"
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(lock_path), flags, 0o600)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise BackupError(f"Refusing symlink lock file: {lock_path}") from exc
        raise BackupError(f"Could not acquire directory lock {lock_path}: {exc}") from exc

    locked = False
    try:
        if os.name == "posix":
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
            if _fcntl is not None:
                _fcntl.flock(fd, _fcntl.LOCK_EX)
                locked = True
        elif _msvcrt is not None:  # pragma: no cover - Windows
            os.lseek(fd, 0, os.SEEK_SET)
            if os.fstat(fd).st_size == 0:
                os.write(fd, b"\x00")
                os.lseek(fd, 0, os.SEEK_SET)
            _msvcrt.locking(fd, _msvcrt.LK_LOCK, 1)
            locked = True
        yield
    finally:
        if locked:
            try:
                if os.name == "posix" and _fcntl is not None:
                    _fcntl.flock(fd, _fcntl.LOCK_UN)
                elif _msvcrt is not None:  # pragma: no cover - Windows
                    os.lseek(fd, 0, os.SEEK_SET)
                    _msvcrt.locking(fd, _msvcrt.LK_UNLCK, 1)
            except OSError:
                pass
        try:
            os.close(fd)
        except OSError:
            pass


def _download_verified_part(
    session: AuthSession,
    job: dict[str, Any],
    work_dir: Path,
    *,
    prefix: str,
    console: Console,
    retries: int = MAX_RETRIES,
) -> tuple[Path, int, dict[str, Any]]:
    """Stream export ZIP into a 0600 .part file in work_dir and verify size & ZIP integrity."""
    work_dir.mkdir(parents=True, exist_ok=True)
    download_url, send_auth = _resolve_download_url(session.api_base, job)
    expected_job_size = job.get("file_size_bytes")
    if not isinstance(expected_job_size, int) or expected_job_size < 0:
        expected_job_size = None

    last_error: Exception | None = None
    refreshed_auth = False

    for attempt in range(max(1, retries)):
        part_path = work_dir / f".{prefix}.{secrets.token_hex(6)}.part"
        fd = -1
        try:
            headers = session.auth_headers() if send_auth else {}
            try:
                resp = _open_with_safe_redirects(download_url, headers=headers, timeout=HTTP_TIMEOUT)
            except urllib.error.HTTPError as exc:
                code = exc.code
                body_bytes = exc.read(10 * 1024 * 1024)
                exc.close()
                if code == 401 and send_auth and not refreshed_auth and session.refresh_credentials():
                    refreshed_auth = True
                    continue
                if code >= 500 or code == 429:
                    last_error = BackupError(f"Download failed with HTTP {code}")
                    if attempt < retries - 1:
                        time.sleep(float(2**attempt))
                        continue
                    raise last_error
                try:
                    parsed = json.loads(body_bytes)
                except Exception:
                    parsed = body_bytes.decode("utf-8", errors="replace")
                detail = _extract_error_message(parsed, f"HTTP {code}")
                raise BackupError(f"Failed to download export ({code}): {detail}") from exc
            except (
                urllib.error.URLError,
                http.client.HTTPException,
                socket.timeout,
                TimeoutError,
                OSError,
            ) as exc:
                reason = exc.reason if isinstance(exc, urllib.error.URLError) else exc
                raise NetworkError(f"Download connection failed: {redact_text(str(reason))}") from exc

            with resp:
                raw_cl = resp.headers.get("Content-Length")
                content_length: int | None = None
                if raw_cl is not None:
                    try:
                        content_length = int(raw_cl.strip())
                        if content_length < 0:
                            raise ValueError("negative Content-Length")
                    except ValueError as exc:
                        raise BackupError(f"Invalid Content-Length header: {raw_cl!r}") from exc

                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                fd = os.open(str(part_path), flags, 0o600)
                if os.name == "posix":
                    try:
                        os.fchmod(fd, 0o600)
                    except OSError:
                        pass

                bytes_written = 0
                with os.fdopen(fd, "wb") as handle:
                    fd = -1
                    while True:
                        try:
                            chunk = resp.read(CHUNK_SIZE)
                        except (
                            http.client.IncompleteRead,
                            http.client.HTTPException,
                            socket.timeout,
                            TimeoutError,
                            urllib.error.URLError,
                            OSError,
                        ) as exc:
                            raise NetworkError(
                                f"Download interrupted mid-stream: {redact_text(str(exc))}"
                            ) from exc
                        if not chunk:
                            break
                        handle.write(chunk)
                        bytes_written += len(chunk)
                        if content_length is not None and bytes_written > content_length:
                            raise BackupError(
                                f"Download exceeded declared Content-Length ({content_length} bytes)."
                            )
                        if content_length:
                            pct = min(100, int((bytes_written / content_length) * 100))
                            console.status(f"Downloading export: {pct}% ({_format_bytes(bytes_written)})")
                        else:
                            console.status(f"Downloading export: {_format_bytes(bytes_written)}")
                    handle.flush()
                    os.fsync(handle.fileno())

            if content_length is not None and bytes_written != content_length:
                raise NetworkError(
                    f"Incomplete download: received {bytes_written} of {content_length} bytes."
                )
            if expected_job_size is not None and bytes_written != expected_job_size:
                raise NetworkError(
                    f"Download size mismatch: received {bytes_written} bytes, "
                    f"expected {expected_job_size} bytes."
                )

            manifest = verify_export_zip(part_path)
            return part_path, bytes_written, manifest

        except NetworkError as exc:
            last_error = exc
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
                fd = -1
            _safe_unlink(part_path)
            if attempt < retries - 1:
                time.sleep(float(2**attempt))
                continue
            raise BackupError(f"{exc} (after {retries} attempts)") from exc
        except BaseException:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
            _safe_unlink(part_path)
            raise

    raise BackupError(str(last_error or "Download failed."))


def _publish_part_file(part_path: Path, dest_path: Path, *, allow_overwrite: bool) -> None:
    """Atomically publish a verified .part file to dest_path (never overwriting when disabled)."""
    if dest_path.is_symlink():
        raise BackupError(f"Refusing to overwrite symlink destination: {dest_path}")
    if dest_path.exists() and dest_path.is_dir():
        raise BackupError(f"Destination path is a directory, expected a .zip file: {dest_path}")

    if allow_overwrite:
        os.replace(part_path, dest_path)
        return

    if dest_path.exists() or dest_path.is_symlink():
        raise FileExistsError(f"Destination already exists: {dest_path}")

    if hasattr(os, "link"):
        try:
            os.link(part_path, dest_path)
        except FileExistsError:
            raise
        except OSError:
            if dest_path.exists() or dest_path.is_symlink():
                raise FileExistsError(f"Destination already exists: {dest_path}")
            os.replace(part_path, dest_path)
        else:
            _safe_unlink(part_path)
    else:
        os.replace(part_path, dest_path)


def download_export_atomic(
    session: AuthSession,
    job: dict[str, Any],
    dest_path: Path,
    *,
    console: Console,
    retries: int = MAX_RETRIES,
) -> tuple[int, dict[str, Any]]:
    """Stream export ZIP to a 0600 .part file, verify size & ZIP integrity, then atomically publish."""
    if dest_path.is_symlink():
        raise BackupError(f"Refusing to overwrite symlink destination: {dest_path}")
    if dest_path.exists() and dest_path.is_dir():
        raise BackupError(f"Destination path is a directory, expected a .zip file: {dest_path}")

    part_path, bytes_written, manifest = _download_verified_part(
        session,
        job,
        dest_path.parent,
        prefix=dest_path.name,
        console=console,
        retries=retries,
    )
    try:
        with directory_lock(dest_path.parent):
            _publish_part_file(part_path, dest_path, allow_overwrite=True)
    except BaseException:
        _safe_unlink(part_path)
        raise

    console.finish_status(
        f"{console.green}Downloaded and verified ({_format_bytes(bytes_written)}){console.reset}"
    )
    return bytes_written, manifest


def publish_export_backup(
    session: AuthSession,
    job: dict[str, Any],
    dest_path: Path,
    *,
    rotation_dir: Path | None,
    keep: int | None,
    console: Console,
    retries: int = MAX_RETRIES,
    now_func: Callable[[], time.struct_time] = time.gmtime,
) -> tuple[Path, int, dict[str, Any], list[Path]]:
    """Download, verify, serialize publication under a directory lock, and optionally rotate."""
    work_dir = rotation_dir if rotation_dir is not None else dest_path.parent
    part_path, bytes_written, manifest = _download_verified_part(
        session,
        job,
        work_dir,
        prefix="penfield-backup" if rotation_dir is not None else dest_path.name,
        console=console,
        retries=retries,
    )
    pruned: list[Path] = []
    final_path = dest_path
    try:
        with directory_lock(work_dir):
            if rotation_dir is not None:
                while True:
                    final_path = _pick_unique_backup_path(rotation_dir, now_func=now_func)
                    try:
                        _publish_part_file(part_path, final_path, allow_overwrite=False)
                        break
                    except FileExistsError:
                        continue
                if keep is not None and final_path.is_file() and not final_path.is_symlink():
                    pruned = prune_old_backups(
                        rotation_dir,
                        keep=keep,
                        newest_path=final_path,
                        account_identity=_manifest_account_identity(manifest),
                    )
            else:
                _publish_part_file(part_path, final_path, allow_overwrite=True)
    except BaseException:
        _safe_unlink(part_path)
        raise

    console.finish_status(
        f"{console.green}Downloaded and verified ({_format_bytes(bytes_written)}){console.reset}"
    )
    return final_path, bytes_written, manifest, pruned


def _safe_unlink(path: Path) -> None:
    try:
        path.unlink()
    except OSError:
        pass


def _format_bytes(num_bytes: int) -> str:
    size = float(num_bytes)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if size < 1024.0 or unit == "GiB":
            return f"{int(size)} B" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024.0
    return f"{num_bytes} B"


# ---------------------------------------------------------------------------
# Output path resolution & --keep N rotation
# ---------------------------------------------------------------------------
def _pick_unique_backup_path(
    output_dir: Path,
    *,
    now_func: Callable[[], time.struct_time] = time.gmtime,
) -> Path:
    stamp = time.strftime("%Y%m%d-%H%M%S", now_func())
    date_part, time_part = stamp.split("-", 1)
    max_suffix: int | None = None
    if output_dir.is_dir():
        for entry in output_dir.iterdir():
            match = _BACKUP_FILENAME_RE.match(entry.name)
            if not match:
                continue
            if match.group(1) == date_part and match.group(2) == time_part:
                seq = int(match.group(3)) if match.group(3) else 0
                if max_suffix is None or seq > max_suffix:
                    max_suffix = seq

    if max_suffix is None:
        candidate = output_dir / f"penfield-backup-{stamp}.zip"
        if not candidate.exists() and not candidate.is_symlink():
            return candidate
        next_suffix = 2
    else:
        next_suffix = 2 if max_suffix < 2 else max_suffix + 1

    while True:
        candidate = output_dir / f"penfield-backup-{stamp}-{next_suffix}.zip"
        if not candidate.exists() and not candidate.is_symlink():
            return candidate
        next_suffix += 1


def resolve_output_target(
    output: str,
    *,
    keep: int | None,
    now_func: Callable[[], time.struct_time] = time.gmtime,
) -> tuple[Path, Path | None]:
    """Return (destination_zip_path, directory_for_rotation_or_None)."""
    if not output or not output.strip():
        raise BackupError("--output must not be empty.")
    if keep is not None and keep < 1:
        raise BackupError("--keep must be at least 1.")

    target = Path(output)
    if target.name.lower().endswith(".zip"):
        if keep is not None:
            raise BackupError("--keep can only be used when --output is a directory, not a .zip file.")
        if target.is_symlink():
            raise BackupError(f"Refusing to overwrite symlink destination: {target}")
        if target.exists() and target.is_dir():
            raise BackupError(f"Output path is a directory, expected a .zip file: {target}")
        return target, None

    if target.exists() and not target.is_dir():
        raise BackupError(f"Output path exists and is not a directory: {target}")

    return _pick_unique_backup_path(target, now_func=now_func), target


def _backup_sort_key(path: Path) -> tuple[str, int, str]:
    match = _BACKUP_FILENAME_RE.match(path.name)
    if not match:
        return ("", -1, path.name)
    date_part, time_part, seq_part = match.groups()
    numeric_suffix = int(seq_part) if seq_part else 0
    return (f"{date_part}-{time_part}", numeric_suffix, path.name)


def prune_old_backups(
    output_dir: Path,
    keep: int,
    newest_path: Path,
    *,
    account_identity: tuple[str, str] | None = None,
) -> list[Path]:
    """Retain only the newest `keep` same-account penfield-backup-*.zip files in output_dir."""
    if keep < 1 or not output_dir.is_dir():
        return []
    if newest_path.is_symlink() or not newest_path.is_file():
        return []

    target_identity = (
        account_identity
        if account_identity is not None
        else _read_archive_account_identity(newest_path)
    )
    if target_identity is None:
        return []

    newest_resolved = newest_path.resolve()
    candidates: list[Path] = []
    for entry in output_dir.iterdir():
        if entry.is_symlink() or not entry.is_file():
            continue
        if not _BACKUP_FILENAME_RE.match(entry.name):
            continue
        if entry.resolve() == newest_resolved:
            continue
        entry_identity = _read_archive_account_identity(entry)
        if entry_identity != target_identity:
            continue
        candidates.append(entry)

    candidates.sort(key=_backup_sort_key, reverse=True)
    to_remove = candidates[max(0, keep - 1) :]
    removed: list[Path] = []
    unlink_errors: list[str] = []
    for old_path in to_remove:
        try:
            old_path.unlink()
            removed.append(old_path)
        except OSError as exc:
            unlink_errors.append(f"{old_path.name}: {exc}")

    if unlink_errors:
        joined = "; ".join(unlink_errors)
        raise BackupError(
            f"Backup saved to {newest_path}, but failed to prune {len(unlink_errors)} "
            f"older backup(s): {joined}"
        )
    return removed


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="penfield-backup",
        description="Download a verified Penfield export ZIP via /api/v2/exports.",
        epilog=f"OAuth credentials cached in: {_auth_path()}",
        allow_abbrev=False,
    )
    parser.add_argument(
        "-o",
        "--output",
        default=DEFAULT_OUTPUT_DIR,
        help=f"output directory or exact .zip path (default: ./{DEFAULT_OUTPUT_DIR})",
    )
    parser.add_argument(
        "--keep",
        type=int,
        default=None,
        metavar="N",
        help="keep only the newest N penfield-backup-*.zip files in the output directory",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="suppress normal stdout on success (errors still print to stderr)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_EXPORT_TIMEOUT,
        metavar="SECONDS",
        help=f"max seconds to wait for export generation (default: {DEFAULT_EXPORT_TIMEOUT})",
    )
    parser.add_argument(
        "--api-key-file",
        default=None,
        metavar="PATH",
        help="path to a chmod 600 file containing a Penfield API key (for cron/CI)",
    )
    parser.add_argument(
        "--api-base",
        default=DEFAULT_API_BASE,
        metavar="URL",
        help=f"Penfield API base URL (default: {DEFAULT_API_BASE})",
    )
    parser.add_argument(
        "--auth-base",
        default=DEFAULT_AUTH_BASE,
        metavar="URL",
        help=f"Penfield OAuth base URL (default: {DEFAULT_AUTH_BASE})",
    )
    parser.add_argument(
        "--logout",
        action="store_true",
        help="remove cached OAuth credentials and exit",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {VERSION}",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    console = Console(quiet=args.quiet)

    if args.logout:
        removed = clear_auth()
        if removed:
            console.info(f"  {console.green}Logged out.{console.reset} Cached credentials removed.")
        else:
            console.info("  No cached credentials found.")
        return 0

    timeout = validate_timeout(args.timeout)

    api_base = validate_base_url(args.api_base, flag_name="--api-base")
    auth_base = validate_base_url(args.auth_base, flag_name="--auth-base")
    dest_path, rotation_dir = resolve_output_target(args.output, keep=args.keep)
    api_key_file = Path(args.api_key_file).expanduser() if args.api_key_file else None

    console.banner()

    session = authenticate(
        api_base=api_base,
        auth_base=auth_base,
        api_key_file=api_key_file,
        console=console,
        quiet=args.quiet,
    )

    console.status("Starting Penfield export job...")
    try:
        job = create_export_job(session)
    except BackupError as exc:
        if (
            "(401)" in str(exc)
            and session.auth_mode == "oauth"
            and not args.quiet
            and _is_interactive()
        ):
            console.finish_status()
            session = interactive_oauth_login(
                api_base=api_base,
                auth_base=auth_base,
                cached_client_id=session.client_id,
                console=console,
            )
            console.status("Starting Penfield export job...")
            job = create_export_job(session)
        else:
            raise
    ready_job = poll_export_job(session, job, timeout=timeout, console=console)
    dest_path, size_bytes, manifest, pruned = publish_export_backup(
        session,
        ready_job,
        dest_path,
        rotation_dir=rotation_dir,
        keep=args.keep,
        console=console,
    )

    counts = manifest.get("counts") if isinstance(manifest.get("counts"), dict) else {}
    console.info(f"\n  {console.green}{console.bold}Backup complete!{console.reset}")
    console.info(f"  File: {console.blue}{dest_path.resolve()}{console.reset} ({_format_bytes(size_bytes)})")
    if counts:
        summary_parts = [
            f"{counts[k]} {k}"
            for k in ("memories", "relationships", "contexts", "artifacts", "documents")
            if isinstance(counts.get(k), int)
        ]
        if summary_parts:
            console.info(f"  Contents: {', '.join(summary_parts)}")
    if pruned:
        console.info(f"  Pruned {len(pruned)} older backup(s) (--keep {args.keep}).")
    console.info("")
    return 0


def _cli_entry() -> None:
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        raise SystemExit(130)
    except BackupError as exc:
        Console().error(str(exc))
        raise SystemExit(1)
    except SystemExit:
        raise
    except Exception as exc:
        Console().error(f"Unexpected error ({type(exc).__name__}): {exc}")
        raise SystemExit(1)


if __name__ == "__main__":
    _cli_entry()
