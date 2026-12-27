"""Zero-dependency stdlib unittest suite for penfield_backup.py."""

from __future__ import annotations

import contextlib
import hashlib
import http.client
import http.server
import io
import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import zipfile
from pathlib import Path
from typing import Any, Callable
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

import penfield_backup as pb  # noqa: E402


def _make_valid_export_zip_bytes(
    counts: dict[str, int] | None = None,
    *,
    tenant_id: str = "pf_test_tenant",
    user_id: str = "00000000-0000-0000-0000-000000000001",
) -> bytes:
    buf = io.BytesIO()
    effective_counts = counts or {
        "memories": 2,
        "relationships": 1,
        "contexts": 0,
        "artifacts": 0,
        "documents": 0,
    }
    manifest = {
        "schema_version": "1.0.0",
        "exported_at": "2026-12-23T00:00:00Z",
        "source_tenant_id": tenant_id,
        "source_user_id": user_id,
        "counts": effective_counts,
        "producer": "penfield-api",
    }
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", json.dumps(manifest))
        zf.writestr(
            "memories.jsonl",
            '{"id":"m1","content":"hello","memory_type":"fact"}\n'
            '{"id":"m2","content":"world","memory_type":"fact"}\n',
        )
        zf.writestr(
            "relationships.jsonl",
            '{"id":"r1","from_id":"m1","to_id":"m2","relationship_type":"supports"}\n',
        )
        zf.writestr("contexts.jsonl", "")
        zf.writestr("artifacts.jsonl", "")
        zf.writestr("documents.jsonl", "")
    return buf.getvalue()


def _make_full_export_zip_bytes(
    *,
    tenant_id: str = "pf_test_tenant",
    user_id: str = "00000000-0000-0000-0000-000000000001",
    include_doc_blob: bool = True,
    include_artifact_blob: bool = True,
    doc_size_override: int | None = None,
    doc_sha256_override: str | None = None,
) -> bytes:
    """Build a complete 5-section export ZIP with memory, relationship, context, artifact, and document."""
    art_bytes = b"# Notes\nHello artifact.\n"
    doc_bytes = b"%PDF-1.4\n% synthetic binary document\n"
    art_sha = hashlib.sha256(art_bytes).hexdigest()
    doc_sha = (
        doc_sha256_override
        if doc_sha256_override is not None
        else hashlib.sha256(doc_bytes).hexdigest()
    )
    doc_size = doc_size_override if doc_size_override is not None else len(doc_bytes)

    manifest = {
        "schema_version": "1.0.0",
        "exported_at": "2026-12-23T00:00:00Z",
        "source_tenant_id": tenant_id,
        "source_user_id": user_id,
        "counts": {
            "memories": 2,
            "relationships": 1,
            "contexts": 1,
            "artifacts": 1,
            "documents": 1,
        },
        "producer": "penfield-api",
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", json.dumps(manifest))
        zf.writestr(
            "memories.jsonl",
            json.dumps({"id": "m1", "content": "hello", "memory_type": "fact", "tags": ["alpha"]})
            + "\n"
            + json.dumps({"id": "m2", "content": "world", "memory_type": "insight"})
            + "\n",
        )
        zf.writestr(
            "relationships.jsonl",
            json.dumps(
                {
                    "id": "r1",
                    "from_id": "m1",
                    "to_id": "m2",
                    "relationship_type": "supports",
                    "direction_type": "DIRECTED",
                }
            )
            + "\n",
        )
        zf.writestr(
            "contexts.jsonl",
            json.dumps(
                {
                    "id": "ctx-1",
                    "name": "Project Notes",
                    "memory_ids": ["m1", "m2"],
                    "memory_count": 2,
                }
            )
            + "\n",
        )
        zf.writestr(
            "artifacts.jsonl",
            json.dumps(
                {
                    "path": "/notes/readme.md",
                    "content_type": "text/markdown",
                    "size_bytes": len(art_bytes),
                    "sha256": art_sha,
                }
            )
            + "\n",
        )
        zf.writestr(
            "documents.jsonl",
            json.dumps(
                {
                    "id": "doc-1",
                    "filename": "report.pdf",
                    "mime_type": "application/pdf",
                    "size_bytes": doc_size,
                    "sha256": doc_sha,
                }
            )
            + "\n",
        )
        if include_artifact_blob:
            zf.writestr("artifacts/notes/readme.md", art_bytes)
        if include_doc_blob:
            zf.writestr("documents/doc-1/original.pdf", doc_bytes)
    return buf.getvalue()


def _make_corrupt_crc_zip_bytes() -> bytes:
    # Stored ZIP with flipped payload byte -> triggers CRC-32 mismatch (testzip() != None)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("manifest.json", '{"schema_version":"1.0.0","counts":{}}')
        zf.writestr("memories.jsonl", '{"id":"m1","content":"hello"}\n')
    raw = bytearray(buf.getvalue())
    needle = b'"hello"'
    pos = raw.find(needle)
    assert pos != -1
    raw[pos + 1] ^= 0x01
    return bytes(raw)


def _make_corrupt_deflate_zip_bytes() -> bytes:
    raw = bytearray(_make_valid_export_zip_bytes())
    m_idx = raw.find(b"manifest.json")
    assert m_idx != -1
    raw[m_idx + len(b"manifest.json") + 2] ^= 0xFF
    return bytes(raw)


class _LocalServer:
    """Context manager running a threaded stdlib HTTP server on 127.0.0.1."""

    def __init__(self, handler_fn: Callable[[http.server.BaseHTTPRequestHandler], None]) -> None:
        self._handler_fn = handler_fn
        self.server: http.server.ThreadingHTTPServer | None = None
        self.thread: threading.Thread | None = None
        self.url = ""

    def __enter__(self) -> _LocalServer:
        handler_fn = self._handler_fn

        class _Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:  # noqa: N802
                handler_fn(self)

            def do_POST(self) -> None:  # noqa: N802
                handler_fn(self)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        host, port = self.server.server_address[:2]
        self.url = f"http://{host}:{port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
        if self.thread is not None:
            self.thread.join(timeout=5)


def _send_json(handler: http.server.BaseHTTPRequestHandler, code: int, payload: Any) -> None:
    body = json.dumps(payload).encode("utf-8")
    try:
        handler.send_response(code)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(body)))
        handler.send_header("Connection", "close")
        handler.end_headers()
        handler.wfile.write(body)
    except (BrokenPipeError, ConnectionResetError):
        pass


def _read_body(handler: http.server.BaseHTTPRequestHandler) -> bytes:
    length = int(handler.headers.get("Content-Length", "0") or "0")
    return handler.rfile.read(length) if length > 0 else b""


class BaseBackupTestCase(unittest.TestCase):
    def setUp(self) -> None:
        pb.clear_registered_secrets()
        self._tmpdir_obj = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmpdir_obj.name)
        self.config_dir = self.tmp / "config"
        self.config_dir.mkdir()

    def tearDown(self) -> None:
        pb.clear_registered_secrets()
        self._tmpdir_obj.cleanup()

    @contextlib.contextmanager
    def isolated_env(self, extra_env: dict[str, str] | None = None):
        env = {
            "XDG_CONFIG_HOME": str(self.config_dir),
            "APPDATA": str(self.config_dir),
            "NO_COLOR": "1",
        }
        if extra_env:
            env.update(extra_env)
        clean = {k: v for k, v in os.environ.items() if k != "PENFIELD_API_KEY"}
        clean.update(env)
        with mock.patch.dict(os.environ, clean, clear=True):
            yield


# ---------------------------------------------------------------------------
# URL & Secret Redaction Tests
# ---------------------------------------------------------------------------
class TestUrlValidationAndRedaction(BaseBackupTestCase):
    def test_validate_base_url_accepts_https_and_loopback_http(self) -> None:
        self.assertEqual(
            pb.validate_base_url("https://api.penfield.app/"), "https://api.penfield.app"
        )
        self.assertEqual(
            pb.validate_base_url("http://127.0.0.1:8080/"), "http://127.0.0.1:8080"
        )
        self.assertEqual(pb.validate_base_url("http://localhost:9000"), "http://localhost:9000")

    def test_validate_base_url_rejects_remote_http_userinfo_and_query(self) -> None:
        for bad in (
            "http://api.penfield.app",
            "ftp://api.penfield.app",
            "https://user:pass@api.penfield.app",
            "https://api.penfield.app?foo=bar",
            "https://api.penfield.app#frag",
            "https://api.penfield.app\r\nX-Inject: 1",
        ):
            with self.assertRaises(pb.BackupError):
                pb.validate_base_url(bad)

    def test_validate_download_url_refuses_http_downgrade(self) -> None:
        with self.assertRaises(pb.BackupError):
            pb.validate_download_url("http://127.0.0.1:8080/export.zip", allow_local_http=False)
        with self.assertRaises(pb.BackupError):
            pb.validate_download_url("http://r2.example.com/export.zip", allow_local_http=True)
        with self.assertRaises(pb.BackupError):
            pb.validate_download_url("file:///etc/passwd", allow_local_http=True)
        self.assertEqual(
            pb.validate_download_url("https://storage.example.com/file.zip", allow_local_http=False),
            "https://storage.example.com/file.zip",
        )

    def test_redact_text_scrubs_api_keys_tokens_jwts_and_signed_urls(self) -> None:
        fake_key = "tm_" + "p_synthetic_key_9876543210abcdef"
        fake_jwt = "eyJ" + "hbGciOiJIUzI1NiJ9.eyJ" + "zdWIiOiJ0ZXN0In0.sig_" + "secretvalue123"
        fake_sig = "sig_" + "supersecret_r2_signature_xyz"
        pb.register_secret(fake_key)
        msg = (
            f"Failed with Authorization: Bearer {fake_key} and jwt {fake_jwt} "
            f"at https://r2.example.com/export.zip?X-Amz-Signature={fake_sig}&part=1"
        )
        redacted = pb.redact_text(msg)
        self.assertNotIn(fake_key, redacted)
        self.assertNotIn(fake_jwt, redacted)
        self.assertNotIn(fake_sig, redacted)
        self.assertIn("[REDACTED]", redacted)
        self.assertIn("X-Amz-Signature=REDACTED", redacted)
        self.assertIn("part=1", redacted)

    def test_no_raw_api_key_cli_flag(self) -> None:
        parser = pb.build_parser()
        with mock.patch("sys.stderr", new_callable=io.StringIO):
            with self.assertRaises(SystemExit) as ctx:
                parser.parse_args(["--api-key", "secret-val"])
        self.assertEqual(ctx.exception.code, 2)


# ---------------------------------------------------------------------------
# API Key File & Auth Precedence Tests
# ---------------------------------------------------------------------------
class TestApiKeyAndAuth(BaseBackupTestCase):
    def test_api_key_file_enforces_0600_and_rejects_symlink_dir_fifo_wrong_uid(self) -> None:
        fake_key = "tm_" + "p_file_secret_value_1234567890"
        key_file = self.tmp / "api-key"
        key_file.write_text(fake_key + "\n", encoding="utf-8")

        if os.name == "posix":
            # Open permissions refused
            os.chmod(key_file, 0o644)
            with self.assertRaises(pb.BackupError) as ctx:
                pb.read_api_key_file(key_file)
            self.assertIn("chmod 600", str(ctx.exception))

            # Group-readable refused
            os.chmod(key_file, 0o640)
            with self.assertRaises(pb.BackupError):
                pb.read_api_key_file(key_file)

            # 0600 accepted
            os.chmod(key_file, 0o600)
            self.assertEqual(pb.read_api_key_file(key_file), fake_key)

            # 0400 also accepted
            os.chmod(key_file, 0o400)
            self.assertEqual(pb.read_api_key_file(key_file), fake_key)
            os.chmod(key_file, 0o600)
        else:
            self.assertEqual(pb.read_api_key_file(key_file), fake_key)

        # Symlink refused via O_NOFOLLOW (POSIX) or is_symlink() (Windows)
        link_path = self.tmp / "key-link"
        try:
            link_path.symlink_to(key_file)
        except OSError:
            if os.name == "posix":
                raise
        else:
            with self.assertRaises(pb.BackupError) as ctx:
                pb.read_api_key_file(link_path)
            self.assertIn("symlink", str(ctx.exception).lower())

        # Directory refused
        subdir = self.tmp / "key-dir"
        subdir.mkdir()
        os.chmod(subdir, 0o700)
        with self.assertRaises(pb.BackupError):
            pb.read_api_key_file(subdir)

        if os.name == "posix":
            # FIFO refused immediately without blocking (O_NONBLOCK + S_ISREG)
            fifo = self.tmp / "key-fifo"
            os.mkfifo(fifo, 0o600)
            with self.assertRaises(pb.BackupError) as ctx:
                pb.read_api_key_file(fifo)
            self.assertIn("non-regular", str(ctx.exception).lower())

            # Wrong UID refused
            real_fstat = os.fstat

            def fake_fstat(fd: int):
                st = real_fstat(fd)
                return os.stat_result(
                    (
                        st.st_mode,
                        st.st_ino,
                        st.st_dev,
                        st.st_nlink,
                        st.st_uid + 1,
                        st.st_gid,
                        st.st_size,
                        st.st_atime,
                        st.st_mtime,
                        st.st_ctime,
                    )
                )

            with mock.patch("os.fstat", side_effect=fake_fstat):
                with self.assertRaises(pb.BackupError) as ctx:
                    pb.read_api_key_file(key_file)
                self.assertIn("owned by the current user", str(ctx.exception))

        # Empty / multiline key refused
        bad_key = self.tmp / "bad-key"
        bad_key.write_text("line1\nline2\n", encoding="utf-8")
        os.chmod(bad_key, 0o600)
        with self.assertRaises(pb.BackupError):
            pb.read_api_key_file(bad_key)

    def test_auth_precedence_file_over_env_over_oauth_cache(self) -> None:
        file_key = "tm_" + "p_from_file_precedence_1111"
        env_key = "tm_" + "p_from_env_precedence_2222"
        oauth_tok = "oauth_" + "cached_token_3333"
        exchanged_seen: list[str] = []

        def handler(req: http.server.BaseHTTPRequestHandler) -> None:
            if req.path == "/api/v2/auth/token" and req.command == "POST":
                exchanged_seen.append(req.headers.get("Authorization", ""))
                _send_json(
                    req,
                    200,
                    {"status": "success", "data": {"access_token": "jwt_" + "from_exchange"}},
                )
                return
            _send_json(req, 404, {"detail": "not found"})

        key_file = self.tmp / "api-key"
        key_file.write_text(file_key + "\n", encoding="utf-8")
        os.chmod(key_file, 0o600)

        with _LocalServer(handler) as srv:
            with self.isolated_env({"PENFIELD_API_KEY": env_key}):
                pb.save_auth("cid", oauth_tok, "rt", api_base=srv.url, auth_base=srv.url)
                console = pb.Console(quiet=True)

                # 1. --api-key-file beats PENFIELD_API_KEY and cached OAuth
                s1 = pb.authenticate(
                    api_base=srv.url,
                    auth_base=srv.url,
                    api_key_file=key_file,
                    console=console,
                    quiet=True,
                )
                self.assertEqual(s1.auth_mode, "api_key")
                self.assertEqual(exchanged_seen[-1], f"Bearer {file_key}")

                # 2. PENFIELD_API_KEY beats cached OAuth
                s2 = pb.authenticate(
                    api_base=srv.url,
                    auth_base=srv.url,
                    api_key_file=None,
                    console=console,
                    quiet=True,
                )
                self.assertEqual(s2.auth_mode, "api_key")
                self.assertEqual(exchanged_seen[-1], f"Bearer {env_key}")

            # 3. Cached OAuth used when neither key file nor env var is set
            with self.isolated_env():
                s3 = pb.authenticate(
                    api_base=srv.url,
                    auth_base=srv.url,
                    api_key_file=None,
                    console=pb.Console(quiet=True),
                    quiet=True,
                )
                self.assertEqual(s3.auth_mode, "oauth")
                self.assertEqual(s3.access_token, oauth_tok)

    def test_oauth_device_code_refresh_logout_and_non_tty_error(self) -> None:
        calls: list[tuple[str, str]] = []

        def handler(req: http.server.BaseHTTPRequestHandler) -> None:
            _ = _read_body(req)
            calls.append((req.command, req.path))
            if req.path == "/oauth/register":
                _send_json(req, 200, {"client_id": "client-123"})
            elif req.path == "/oauth/device_authorization":
                _send_json(
                    req,
                    200,
                    {
                        "device_code": "dev_" + "secret_code_999",
                        "user_code": "ABCD-1234",
                        "verification_uri": "https://portal.penfield.app/device",
                        "verification_uri_complete": "https://portal.penfield.app/device?user_code=ABCD-1234",
                        "interval": 1,
                        "expires_in": 60,
                    },
                )
            elif req.path == "/oauth/token":
                if sum(1 for _, p in calls if p == "/oauth/token") == 1:
                    _send_json(req, 400, {"error": "authorization_pending"})
                elif sum(1 for _, p in calls if p == "/oauth/token") == 2:
                    _send_json(
                        req,
                        200,
                        {
                            "access_token": "tok_" + "initial_access",
                            "refresh_token": "ref_" + "initial_refresh",
                        },
                    )
                else:
                    _send_json(
                        req,
                        200,
                        {
                            "access_token": "tok_" + "refreshed_access",
                            "refresh_token": "ref_" + "rotated_refresh",
                        },
                    )
            else:
                _send_json(req, 404, {"detail": "nope"})

        with _LocalServer(handler) as srv, self.isolated_env():
            # Non-TTY unauthenticated fails clearly with actionable message
            with mock.patch.object(pb, "_is_interactive", return_value=False):
                with self.assertRaises(pb.BackupError) as ctx:
                    pb.authenticate(
                        api_base=srv.url,
                        auth_base=srv.url,
                        api_key_file=None,
                        console=pb.Console(quiet=False),
                        quiet=False,
                    )
                self.assertIn("PENFIELD_API_KEY", str(ctx.exception))

            # Interactive device code login persists 0600 auth.json and never prints device_code
            buf = io.StringIO()
            with mock.patch.object(pb, "_is_interactive", return_value=True):
                with mock.patch("webbrowser.open", return_value=False):
                    with mock.patch("time.sleep"):
                        with contextlib.redirect_stdout(buf):
                            sess = pb.authenticate(
                                api_base=srv.url,
                                auth_base=srv.url,
                                api_key_file=None,
                                console=pb.Console(quiet=False),
                                quiet=False,
                            )
            self.assertEqual(sess.access_token, "tok_" + "initial_access")
            self.assertNotIn("dev_" + "secret_code_999", buf.getvalue())
            auth_file = pb._auth_path()
            self.assertTrue(auth_file.exists())
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(auth_file.stat().st_mode), 0o600)

            # Refresh updates cached tokens
            self.assertTrue(sess.refresh_credentials())
            self.assertEqual(sess.access_token, "tok_" + "refreshed_access")
            cached = pb.load_auth(api_base=srv.url, auth_base=srv.url)
            self.assertEqual(cached["refresh_token"], "ref_" + "rotated_refresh")

            # --logout removes auth file
            with contextlib.redirect_stdout(io.StringIO()):
                rc = pb.main(["--logout"])
            self.assertEqual(rc, 0)
            self.assertFalse(auth_file.exists())


# ---------------------------------------------------------------------------
# End-to-End Export, Download Verification, Redirect & Rotation Tests
# ---------------------------------------------------------------------------
class TestExportWorkflowAndSecurity(BaseBackupTestCase):
    def test_full_export_create_poll_download_atomic_and_manifest_verified(self) -> None:
        zip_bytes = _make_valid_export_zip_bytes()
        poll_count = 0
        auth_headers_seen: list[str] = []

        def handler(req: http.server.BaseHTTPRequestHandler) -> None:
            nonlocal poll_count
            auth_headers_seen.append(req.headers.get("Authorization", ""))
            if req.path == "/api/v2/auth/token" and req.command == "POST":
                _send_json(
                    req,
                    200,
                    {"status": "success", "data": {"access_token": "jwt_" + "valid_session"}},
                )
            elif req.path == "/api/v2/exports" and req.command == "POST":
                _send_json(
                    req,
                    202,
                    {
                        "status": "success",
                        "data": {
                            "id": "job-abc-123",
                            "status": "pending",
                            "current_phase": "pending",
                            "progress_pct": 0,
                        },
                    },
                )
            elif req.path == "/api/v2/exports/job-abc-123" and req.command == "GET":
                poll_count += 1
                if poll_count == 1:
                    _send_json(
                        req,
                        200,
                        {
                            "status": "success",
                            "data": {
                                "id": "job-abc-123",
                                "status": "processing",
                                "current_phase": "memories",
                                "progress_pct": 50,
                            },
                        },
                    )
                else:
                    _send_json(
                        req,
                        200,
                        {
                            "status": "success",
                            "data": {
                                "id": "job-abc-123",
                                "status": "ready",
                                "current_phase": "ready",
                                "progress_pct": 100,
                                "file_size_bytes": len(zip_bytes),
                            },
                        },
                    )
            elif req.path == "/api/v2/exports/job-abc-123/download" and req.command == "GET":
                req.send_response(200)
                req.send_header("Content-Type", "application/zip")
                req.send_header("Content-Length", str(len(zip_bytes)))
                req.send_header("Connection", "close")
                req.end_headers()
                req.wfile.write(zip_bytes)
            else:
                _send_json(req, 404, {"detail": "not found"})

        out_zip = self.tmp / "nested" / "exact-backup.zip"
        fake_key = "tm_" + "p_e2e_test_key_000111222"
        with _LocalServer(handler) as srv:
            with self.isolated_env({"PENFIELD_API_KEY": fake_key}):
                with mock.patch("time.sleep"):
                    stdout = io.StringIO()
                    with contextlib.redirect_stdout(stdout):
                        rc = pb.main(
                            ["--api-base", srv.url, "--auth-base", srv.url, "-o", str(out_zip)]
                        )
                    self.assertEqual(rc, 0)
                    self.assertTrue(out_zip.is_file())
                    if os.name == "posix":
                        self.assertEqual(stat.S_IMODE(out_zip.stat().st_mode), 0o600)
                    self.assertEqual(list(out_zip.parent.glob("*.part")), [])
                    with zipfile.ZipFile(out_zip, "r") as zf:
                        self.assertIsNone(zf.testzip())
                        self.assertIn("manifest.json", zf.namelist())
                    self.assertIn("Backup complete", stdout.getvalue())

    def test_truncated_content_length_rejected_and_part_cleaned_up(self) -> None:
        zip_bytes = _make_valid_export_zip_bytes()
        truncated = zip_bytes[: len(zip_bytes) // 2]

        def handler(req: http.server.BaseHTTPRequestHandler) -> None:
            req.send_response(200)
            req.send_header("Content-Type", "application/zip")
            req.send_header("Content-Length", str(len(zip_bytes)))
            req.send_header("Connection", "close")
            req.end_headers()
            req.wfile.write(truncated)

        dest = self.tmp / "trunc.zip"
        with _LocalServer(handler) as srv, mock.patch("time.sleep"):
            sess = pb.AuthSession(
                api_base=srv.url,
                auth_base=srv.url,
                access_token="tok_" + "trunc",
            )
            with self.assertRaises(pb.BackupError) as ctx:
                pb.download_export_atomic(
                    sess,
                    {"id": "j1", "file_size_bytes": len(zip_bytes)},
                    dest,
                    console=pb.Console(quiet=True),
                    retries=1,
                )
            self.assertIn("Incomplete download", str(ctx.exception))
            self.assertFalse(dest.exists())
            self.assertEqual(list(self.tmp.glob("*.part")), [])

    def test_corrupt_zip_and_missing_manifest_rejected_and_part_cleaned_up(self) -> None:
        bad_payloads = [
            ("non-zip", b"this is not a zip file at all"),
            ("bad-crc", _make_corrupt_crc_zip_bytes()),
            ("bad-deflate", _make_corrupt_deflate_zip_bytes()),
        ]
        # Also build a valid ZIP missing manifest.json
        no_manifest = io.BytesIO()
        with zipfile.ZipFile(no_manifest, "w") as zf:
            zf.writestr("memories.jsonl", "")
        bad_payloads.append(("no-manifest", no_manifest.getvalue()))

        for label, payload in bad_payloads:
            with self.subTest(case=label):
                def handler(req: http.server.BaseHTTPRequestHandler, data: bytes = payload) -> None:
                    req.send_response(200)
                    req.send_header("Content-Type", "application/zip")
                    req.send_header("Content-Length", str(len(data)))
                    req.send_header("Connection", "close")
                    req.end_headers()
                    req.wfile.write(data)

                dest = self.tmp / f"corrupt-{label}.zip"
                with _LocalServer(handler) as srv:
                    sess = pb.AuthSession(
                        api_base=srv.url,
                        auth_base=srv.url,
                        access_token="tok_" + "corrupt",
                    )
                    with self.assertRaises(pb.BackupError):
                        pb.download_export_atomic(
                            sess,
                            {"id": "j-bad"},
                            dest,
                            console=pb.Console(quiet=True),
                            retries=1,
                        )
                    self.assertFalse(dest.exists())
                    self.assertEqual(list(self.tmp.glob("*.part")), [])

    def test_cross_origin_redirect_strips_auth_headers_and_refuses_https_downgrade(self) -> None:
        zip_bytes = _make_valid_export_zip_bytes()
        storage_headers_received: dict[str, str] = {}

        def storage_handler(req: http.server.BaseHTTPRequestHandler) -> None:
            storage_headers_received.clear()
            for k, v in req.headers.items():
                storage_headers_received[k.lower()] = v
            req.send_response(200)
            req.send_header("Content-Type", "application/zip")
            req.send_header("Content-Length", str(len(zip_bytes)))
            req.send_header("Connection", "close")
            req.end_headers()
            req.wfile.write(zip_bytes)

        with _LocalServer(storage_handler) as storage_srv:
            def api_handler(req: http.server.BaseHTTPRequestHandler) -> None:
                req.send_response(302)
                req.send_header("Location", f"{storage_srv.url}/signed/export.zip?sig=abc")
                req.send_header("Content-Length", "0")
                req.send_header("Connection", "close")
                req.end_headers()

            with _LocalServer(api_handler) as api_srv:
                dest = self.tmp / "redirected.zip"
                sess = pb.AuthSession(
                    api_base=api_srv.url,
                    auth_base=api_srv.url,
                    access_token="tok_" + "must_not_leak_cross_origin",
                )
                size, manifest = pb.download_export_atomic(
                    sess,
                    {"id": "j-redir"},
                    dest,
                    console=pb.Console(quiet=True),
                    retries=1,
                )
                self.assertEqual(size, len(zip_bytes))
                self.assertEqual(manifest["schema_version"], "1.0.0")
                # Cross-origin (different port) MUST strip Authorization, X-API-Key, Cookie
                self.assertNotIn("authorization", storage_headers_received)
                self.assertNotIn("x-api-key", storage_headers_received)
                self.assertNotIn("cookie", storage_headers_received)
                self.assertIn("user-agent", storage_headers_received)

        # HTTPS -> HTTP downgrade redirect MUST be refused!
        fake_resp = urllib.error.HTTPError(
            url="https://api.penfield.app/api/v2/exports/1/download",
            code=302,
            msg="Found",
            hdrs={"Location": "http://storage.example.com/export.zip"},  # type: ignore[arg-type]
            fp=io.BytesIO(b""),
        )
        with mock.patch.object(pb._NO_REDIRECT_OPENER, "open", side_effect=fake_resp):
            with self.assertRaises(pb.BackupError) as ctx:
                pb._open_with_safe_redirects(
                    "https://api.penfield.app/api/v2/exports/1/download",
                    headers={"Authorization": "Bearer secret"},
                )
            self.assertIn("non-HTTPS", str(ctx.exception))

    def test_keep_rotation_prunes_only_after_verified_success_and_ignores_unrelated_zips(self) -> None:
        out_dir = self.tmp / "backups"
        out_dir.mkdir()
        old_files = [
            out_dir / "penfield-backup-20260101-000000.zip",
            out_dir / "penfield-backup-20260102-000000.zip",
            out_dir / "penfield-backup-20260103-000000.zip",
        ]
        for p in old_files:
            p.write_bytes(_make_valid_export_zip_bytes())
        unrelated = out_dir / "unrelated-archive.zip"
        unrelated.write_bytes(b"keep me")

        # 1. On failure (corrupt ZIP), NO existing backups are pruned!
        def fail_handler(req: http.server.BaseHTTPRequestHandler) -> None:
            if req.path == "/api/v2/exports" and req.command == "POST":
                _send_json(req, 202, {"status": "success", "data": {"id": "j-fail", "status": "ready"}})
            elif req.path == "/api/v2/exports/j-fail/download":
                body = b"corrupt!"
                req.send_response(200)
                req.send_header("Content-Length", str(len(body)))
                req.send_header("Connection", "close")
                req.end_headers()
                req.wfile.write(body)
            else:
                _send_json(req, 404, {})

        with _LocalServer(fail_handler) as srv, self.isolated_env():
            pb.save_auth("cid", "tok_" + "ok", "rt", api_base=srv.url, auth_base=srv.url)
            with self.assertRaises(pb.BackupError):
                pb.main(
                    [
                        "--api-base",
                        srv.url,
                        "--auth-base",
                        srv.url,
                        "-o",
                        str(out_dir),
                        "--keep",
                        "2",
                        "--quiet",
                    ]
                )
            for p in old_files:
                self.assertTrue(p.exists(), f"{p.name} must not be pruned on failed backup")
            self.assertTrue(unrelated.exists())

        # 2. On success, only newest 2 penfield-backup-*.zip remain + unrelated.zip untouched!
        zip_bytes = _make_valid_export_zip_bytes()

        def ok_handler(req: http.server.BaseHTTPRequestHandler) -> None:
            if req.path == "/api/v2/exports" and req.command == "POST":
                _send_json(req, 202, {"status": "success", "data": {"id": "j-ok", "status": "ready"}})
            elif req.path == "/api/v2/exports/j-ok/download":
                req.send_response(200)
                req.send_header("Content-Type", "application/zip")
                req.send_header("Content-Length", str(len(zip_bytes)))
                req.send_header("Connection", "close")
                req.end_headers()
                req.wfile.write(zip_bytes)
            else:
                _send_json(req, 404, {})

        with _LocalServer(ok_handler) as srv, self.isolated_env():
            pb.save_auth("cid", "tok_" + "ok", "rt", api_base=srv.url, auth_base=srv.url)
            rc = pb.main(
                [
                    "--api-base",
                    srv.url,
                    "--auth-base",
                    srv.url,
                    "-o",
                    str(out_dir),
                    "--keep",
                    "2",
                    "--quiet",
                ]
            )
            self.assertEqual(rc, 0)
            self.assertTrue(unrelated.exists())
            remaining = sorted(p.name for p in out_dir.glob("penfield-backup-*.zip"))
            self.assertEqual(len(remaining), 2)
            self.assertIn("penfield-backup-20260103-000000.zip", remaining)
            self.assertNotIn("penfield-backup-20260101-000000.zip", remaining)
            self.assertNotIn("penfield-backup-20260102-000000.zip", remaining)

        # 3. --keep rejected when -o ends with .zip, and --keep 0 rejected
        with self.assertRaises(pb.BackupError):
            pb.resolve_output_target(str(self.tmp / "single.zip"), keep=3)
        with self.assertRaises(pb.BackupError):
            pb.resolve_output_target(str(out_dir), keep=0)

    def test_quiet_mode_stdout_empty_on_success_and_redacted_stderr_on_error(self) -> None:
        zip_bytes = _make_valid_export_zip_bytes()
        secret_key = "tm_" + "p_quiet_secret_must_never_leak_999"

        def ok_handler(req: http.server.BaseHTTPRequestHandler) -> None:
            if req.path == "/api/v2/auth/token":
                _send_json(req, 200, {"status": "success", "data": {"access_token": "jwt_" + "q"}})
            elif req.path == "/api/v2/exports":
                _send_json(req, 202, {"status": "success", "data": {"id": "j-q", "status": "ready"}})
            elif req.path == "/api/v2/exports/j-q/download":
                req.send_response(200)
                req.send_header("Content-Length", str(len(zip_bytes)))
                req.send_header("Connection", "close")
                req.end_headers()
                req.wfile.write(zip_bytes)
            else:
                _send_json(req, 404, {})

        with _LocalServer(ok_handler) as srv:
            env = {
                **{k: v for k, v in os.environ.items() if k != "PENFIELD_API_KEY"},
                "XDG_CONFIG_HOME": str(self.config_dir),
                "APPDATA": str(self.config_dir),
                "PENFIELD_API_KEY": secret_key,
            }
            proc = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "penfield_backup.py"),
                    "--api-base",
                    srv.url,
                    "--auth-base",
                    srv.url,
                    "-o",
                    str(self.tmp / "quiet-out"),
                    "--quiet",
                ],
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout, "")
            self.assertEqual(proc.stderr, "")

        # Error case: server echoes secret in error body -> CLI MUST redact it on stderr and exit 1
        def echo_err_handler(req: http.server.BaseHTTPRequestHandler) -> None:
            _send_json(
                req,
                401,
                {
                    "status": "error",
                    "error": {"message": f"Rejected key {secret_key}"},
                },
            )

        with _LocalServer(echo_err_handler) as srv:
            env = {
                **{k: v for k, v in os.environ.items() if k != "PENFIELD_API_KEY"},
                "XDG_CONFIG_HOME": str(self.config_dir),
                "APPDATA": str(self.config_dir),
                "PENFIELD_API_KEY": secret_key,
            }
            proc = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "penfield_backup.py"),
                    "--api-base",
                    srv.url,
                    "--auth-base",
                    srv.url,
                    "-o",
                    str(self.tmp / "quiet-err"),
                    "--quiet",
                ],
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(proc.stdout, "")
            self.assertIn("Error:", proc.stderr)
            self.assertNotIn(secret_key, proc.stderr)
            self.assertIn("[REDACTED]", proc.stderr)

    def test_poll_handles_failed_status_and_timeout(self) -> None:
        def fail_job_handler(req: http.server.BaseHTTPRequestHandler) -> None:
            _send_json(
                req,
                200,
                {
                    "status": "success",
                    "data": {
                        "id": "j-err",
                        "status": "failed",
                        "error_message": "disk full",
                    },
                },
            )

        with _LocalServer(fail_job_handler) as srv, mock.patch("time.sleep"):
            sess = pb.AuthSession(api_base=srv.url, auth_base=srv.url, access_token="tok_" + "x")
            with self.assertRaises(pb.BackupError) as ctx:
                pb.poll_export_job(
                    sess,
                    {"id": "j-err", "status": "pending"},
                    timeout=30,
                    console=pb.Console(quiet=True),
                )
            self.assertIn("disk full", str(ctx.exception))

        # Timeout test
        def pending_handler(req: http.server.BaseHTTPRequestHandler) -> None:
            _send_json(
                req,
                200,
                {"status": "success", "data": {"id": "j-slow", "status": "processing"}},
            )

        with _LocalServer(pending_handler) as srv:
            sess = pb.AuthSession(api_base=srv.url, auth_base=srv.url, access_token="tok_" + "x")
            with self.assertRaises(pb.BackupError) as ctx:
                pb.poll_export_job(
                    sess,
                    {"id": "j-slow", "status": "pending"},
                    timeout=0.05,
                    console=pb.Console(quiet=True),
                )
            self.assertIn("timed out", str(ctx.exception))

    def test_part_file_cleaned_up_on_keyboard_interrupt(self) -> None:
        dest = self.tmp / "interrupted.zip"

        class _InterruptStream:
            headers = {"Content-Length": "1000"}

            def __enter__(self):
                return self

            def __exit__(self, *args: Any):
                return False

            def read(self, n: int = -1) -> bytes:
                raise KeyboardInterrupt()

        with mock.patch.object(pb, "_open_with_safe_redirects", return_value=_InterruptStream()):
            sess = pb.AuthSession(
                api_base="https://api.penfield.app",
                auth_base="https://auth.penfield.app",
                access_token="tok_" + "kb",
            )
            with self.assertRaises(KeyboardInterrupt):
                pb.download_export_atomic(
                    sess,
                    {"id": "j-kb"},
                    dest,
                    console=pb.Console(quiet=True),
                    retries=1,
                )
        self.assertFalse(dest.exists())
        self.assertEqual(list(self.tmp.glob("*.part")), [])

    def test_same_second_filename_collision_avoided(self) -> None:
        fixed_now = lambda: time.strptime("20261223-120000", "%Y%m%d-%H%M%S")  # noqa: E731
        d = self.tmp / "coll"
        d.mkdir()
        p1, _ = pb.resolve_output_target(str(d), keep=None, now_func=fixed_now)
        self.assertEqual(p1.name, "penfield-backup-20261223-120000.zip")
        p1.write_bytes(b"1")
        p2, _ = pb.resolve_output_target(str(d), keep=None, now_func=fixed_now)
        self.assertEqual(p2.name, "penfield-backup-20261223-120000-2.zip")

    def test_legacy_v1_auth_scoped_to_default_origin_only(self) -> None:
        with self.isolated_env():
            auth_file = pb._auth_path()
            auth_file.parent.mkdir(parents=True, exist_ok=True)
            auth_file.write_text(
                json.dumps(
                    {
                        "client_id": "v1-cid",
                        "access_token": "v1_" + "legacy_token",
                        "refresh_token": "v1_" + "legacy_refresh",
                    }
                ),
                encoding="utf-8",
            )
            os.chmod(auth_file, 0o600)
            loaded_prod = pb.load_auth(pb.DEFAULT_API_BASE, pb.DEFAULT_AUTH_BASE)
            self.assertEqual(loaded_prod.get("access_token"), "v1_" + "legacy_token")
            loaded_custom = pb.load_auth("https://api-dev.penfield.app", "https://auth-dev.penfield.app")
            self.assertEqual(loaded_custom, {})

    def test_api_key_session_reexchanges_on_401(self) -> None:
        api_key = "tm_" + "p_reexchange_test_key_444"
        exchange_count = 0
        export_attempts = 0

        def handler(req: http.server.BaseHTTPRequestHandler) -> None:
            nonlocal exchange_count, export_attempts
            if req.path == "/api/v2/auth/token" and req.command == "POST":
                exchange_count += 1
                _send_json(
                    req,
                    200,
                    {"status": "success", "data": {"access_token": f"jwt_fresh_{exchange_count}"}},
                )
            elif req.path == "/api/v2/exports" and req.command == "POST":
                export_attempts += 1
                if req.headers.get("Authorization") == "Bearer jwt_v1":
                    _send_json(req, 401, {"status": "error", "error": {"message": "expired"}})
                else:
                    _send_json(
                        req,
                        202,
                        {"status": "success", "data": {"id": "job-reex", "status": "pending"}},
                    )
            else:
                _send_json(req, 404, {})

        with _LocalServer(handler) as srv:
            sess = pb.AuthSession(
                api_base=srv.url,
                auth_base=srv.url,
                access_token="jwt_v1",
                api_key=api_key,
                auth_mode="api_key",
            )
            job = pb.create_export_job(sess)
            self.assertEqual(job["id"], "job-reex")
            self.assertEqual(exchange_count, 1)
            self.assertEqual(export_attempts, 2)

    def test_invalid_job_id_and_symlink_destination_refused(self) -> None:
        def bad_id_handler(req: http.server.BaseHTTPRequestHandler) -> None:
            _send_json(
                req,
                202,
                {"status": "success", "data": {"id": "../../etc/passwd", "status": "ready"}},
            )

        with _LocalServer(bad_id_handler) as srv:
            sess = pb.AuthSession(api_base=srv.url, auth_base=srv.url, access_token="tok_" + "x")
            with self.assertRaises(pb.BackupError):
                pb.create_export_job(sess)

        real_target = self.tmp / "real.zip"
        real_target.write_bytes(b"original")
        link_dest = self.tmp / "link.zip"
        try:
            link_dest.symlink_to(real_target)
        except OSError:
            if os.name == "posix":
                raise
        else:
            with self.assertRaises(pb.BackupError) as ctx:
                pb.resolve_output_target(str(link_dest), keep=None)
            self.assertIn("symlink", str(ctx.exception).lower())

    def test_cross_origin_download_url_omits_auth_header(self) -> None:
        url, send_auth = pb._resolve_download_url(
            "https://api.penfield.app",
            {"id": "j1", "download_url": "https://r2.cloudflarestorage.com/exports/j1.zip?sig=1"},
        )
        self.assertTrue(url.startswith("https://r2.cloudflarestorage.com/"))
        self.assertFalse(send_auth)

        with self.assertRaises(pb.BackupError):
            pb._resolve_download_url(
                "https://api.penfield.app",
                {"id": "j1", "download_url": "http://r2.cloudflarestorage.com/exports/j1.zip"},
            )

    def test_version_flag_outputs_clean_version_without_banner(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(REPO_ROOT / "penfield_backup.py"), "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), f"penfield-backup {pb.VERSION}")

    def test_windows_auth_path_isolated_via_appdata(self) -> None:
        with self.isolated_env():
            with mock.patch.object(sys, "platform", "win32"):
                auth_path = pb._auth_path()
            self.assertTrue(str(auth_path).startswith(str(self.config_dir)))

    def test_concurrent_publish_same_second_and_keep_one_never_overwrite_or_wipe(self) -> None:
        zip_a = _make_valid_export_zip_bytes(
            {"memories": 2, "relationships": 1, "contexts": 0, "artifacts": 0, "documents": 0}
        )
        zip_b = _make_valid_export_zip_bytes(
            {"memories": 2, "relationships": 1, "contexts": 0, "artifacts": 0, "documents": 0}
        )

        def handler(req: http.server.BaseHTTPRequestHandler) -> None:
            if req.path == "/api/v2/auth/token":
                _send_json(req, 200, {"status": "success", "data": {"access_token": "jwt_" + "conc"}})
            elif req.path == "/api/v2/exports":
                _send_json(req, 202, {"status": "success", "data": {"id": "j-conc", "status": "ready"}})
            elif req.path == "/api/v2/exports/j-conc/download":
                body = zip_a
                req.send_response(200)
                req.send_header("Content-Type", "application/zip")
                req.send_header("Content-Length", str(len(body)))
                req.send_header("Connection", "close")
                req.end_headers()
                req.wfile.write(body)
            else:
                _send_json(req, 404, {})

        # 1. Two concurrent publishes in the exact same second without --keep MUST produce 2 files
        out_no_keep = self.tmp / "conc-no-keep"
        out_no_keep.mkdir()
        fixed_now = lambda: time.strptime("20261223-120000", "%Y%m%d-%H%M%S")  # noqa: E731
        results: list[Path] = []
        errors: list[BaseException] = []
        barrier = threading.Barrier(2)

        with _LocalServer(handler) as srv:
            def worker() -> None:
                try:
                    sess = pb.AuthSession(
                        api_base=srv.url,
                        auth_base=srv.url,
                        access_token="jwt_" + "conc",
                    )
                    barrier.wait(timeout=5)
                    dest, _, _, _ = pb.publish_export_backup(
                        sess,
                        {"id": "j-conc", "status": "ready"},
                        out_no_keep / "penfield-backup-20261223-120000.zip",
                        rotation_dir=out_no_keep,
                        keep=None,
                        console=pb.Console(quiet=True),
                        retries=1,
                        now_func=fixed_now,
                    )
                    results.append(dest)
                except BaseException as exc:  # pragma: no cover
                    errors.append(exc)

            threads = [threading.Thread(target=worker), threading.Thread(target=worker)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10)

            self.assertEqual(errors, [])
            self.assertEqual(len(results), 2)
            self.assertEqual(len({p.name for p in results}), 2)
            zips = sorted(out_no_keep.glob("penfield-backup-*.zip"))
            self.assertEqual(len(zips), 2)
            for zp in zips:
                with zipfile.ZipFile(zp, "r") as zf:
                    self.assertIsNone(zf.testzip())

            # 2. Concurrent real subprocesses with --keep 1 MUST serialize and leave 1 valid archive
            out_keep1 = self.tmp / "conc-keep1"
            out_keep1.mkdir()
            env = {
                **{k: v for k, v in os.environ.items() if k != "PENFIELD_API_KEY"},
                "XDG_CONFIG_HOME": str(self.config_dir),
                "APPDATA": str(self.config_dir),
                "PENFIELD_API_KEY": "tm_" + "p_concurrent_keep1_test_key",
            }
            cmd = [
                sys.executable,
                str(REPO_ROOT / "penfield_backup.py"),
                "--api-base",
                srv.url,
                "--auth-base",
                srv.url,
                "-o",
                str(out_keep1),
                "--keep",
                "1",
                "--quiet",
            ]
            procs = [
                subprocess.Popen(
                    cmd,
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                )
                for _ in range(3)
            ]
            for p in procs:
                out, err = p.communicate(timeout=20)
                self.assertEqual(p.returncode, 0, f"stderr={err!r}")
                self.assertEqual(out, "")
                self.assertEqual(err, "")

            remaining = sorted(out_keep1.glob("penfield-backup-*.zip"))
            self.assertEqual(len(remaining), 1)
            with zipfile.ZipFile(remaining[0], "r") as zf:
                self.assertIsNone(zf.testzip())
                self.assertIn("manifest.json", zf.namelist())
            self.assertEqual(list(out_keep1.glob("*.part")), [])

        # 3. prune_old_backups refuses to prune when newest_path does not exist on disk
        guard_dir = self.tmp / "prune-guard"
        guard_dir.mkdir()
        existing = guard_dir / "penfield-backup-20260101-000000.zip"
        existing.write_bytes(zip_b)
        missing_newest = guard_dir / "penfield-backup-20260102-000000.zip"
        removed = pb.prune_old_backups(guard_dir, keep=1, newest_path=missing_newest)
        self.assertEqual(removed, [])
        self.assertTrue(existing.exists())

    def test_timeout_rejects_non_finite_and_enforces_monotonic_deadline(self) -> None:
        for bad_timeout in (0, -1, float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(pb.BackupError):
                pb.validate_timeout(bad_timeout)

        # Simulated 429 with Retry-After: 60 MUST time out quickly under 0.08s timeout (never 60s!)
        def rate_limit_handler(req: http.server.BaseHTTPRequestHandler) -> None:
            body = json.dumps({"status": "error", "error": {"message": "rate limited"}}).encode("utf-8")
            req.send_response(429)
            req.send_header("Content-Type", "application/json")
            req.send_header("Retry-After", "60")
            req.send_header("Content-Length", str(len(body)))
            req.send_header("Connection", "close")
            req.end_headers()
            req.wfile.write(body)

        with _LocalServer(rate_limit_handler) as srv:
            sess = pb.AuthSession(api_base=srv.url, auth_base=srv.url, access_token="tok_" + "rl")
            start = time.monotonic()
            with mock.patch.object(pb, "time", wraps=time) as mock_time:
                # Let poll_export_job reach the first poll immediately, then enforce real monotonic clock
                real_sleep = time.sleep
                calls = [0]

                def fast_first_sleep(sec: float) -> None:
                    calls[0] += 1
                    if calls[0] == 1:
                        return
                    real_sleep(sec)

                mock_time.sleep = fast_first_sleep
                with self.assertRaises(pb.BackupError) as ctx:
                    pb.poll_export_job(
                        sess,
                        {"id": "j-rl", "status": "pending"},
                        timeout=0.08,
                        console=pb.Console(quiet=True),
                    )
            elapsed = time.monotonic() - start
            self.assertIn("timed out", str(ctx.exception))
            self.assertLess(elapsed, 2.0)

        # Late 200 ready response arriving AFTER monotonic deadline MUST be rejected
        def slow_ready_handler(req: http.server.BaseHTTPRequestHandler) -> None:
            threading.Event().wait(0.15)
            _send_json(req, 200, {"status": "success", "data": {"id": "j-late", "status": "ready"}})

        with _LocalServer(slow_ready_handler) as srv:
            sess = pb.AuthSession(api_base=srv.url, auth_base=srv.url, access_token="tok_" + "late")
            with mock.patch("time.sleep"):
                with self.assertRaises(pb.BackupError) as ctx:
                    pb.poll_export_job(
                        sess,
                        {"id": "j-late", "status": "pending"},
                        timeout=0.06,
                        console=pb.Console(quiet=True),
                    )
            self.assertIn("timed out", str(ctx.exception))

    def test_poll_preserves_missing_job_id_and_rejects_mismatched_job_id(self) -> None:
        # 1. Poll omitting "id" preserves creation job_id
        def omit_id_handler(req: http.server.BaseHTTPRequestHandler) -> None:
            _send_json(req, 200, {"status": "success", "data": {"status": "ready", "progress_pct": 100}})

        with _LocalServer(omit_id_handler) as srv:
            with mock.patch("time.sleep"):
                sess = pb.AuthSession(api_base=srv.url, auth_base=srv.url, access_token="tok_" + "id")
                ready = pb.poll_export_job(
                    sess,
                    {"id": "job-orig-1", "status": "pending"},
                    timeout=30,
                    console=pb.Console(quiet=True),
                )
            self.assertEqual(ready["id"], "job-orig-1")

        # 2. Poll returning a different "id" raises BackupError
        def wrong_id_handler(req: http.server.BaseHTTPRequestHandler) -> None:
            _send_json(
                req,
                200,
                {"status": "success", "data": {"id": "job-other-999", "status": "ready"}},
            )

        with _LocalServer(wrong_id_handler) as srv:
            with mock.patch("time.sleep"):
                sess = pb.AuthSession(api_base=srv.url, auth_base=srv.url, access_token="tok_" + "id2")
                with self.assertRaises(pb.BackupError) as ctx:
                    pb.poll_export_job(
                        sess,
                        {"id": "job-orig-2", "status": "pending"},
                        timeout=30,
                        console=pb.Console(quiet=True),
                    )
            self.assertIn("mismatched job id", str(ctx.exception))

    def test_midstream_incomplete_read_and_socket_timeout_retry_and_cleanup(self) -> None:
        zip_bytes = _make_valid_export_zip_bytes()
        attempt_num = [0]

        class _FlakyStream:
            def __init__(self, mode: str) -> None:
                self.mode = mode
                self.headers = {"Content-Length": str(len(zip_bytes))}
                self._buf = io.BytesIO(zip_bytes)
                self._read_calls = 0

            def __enter__(self) -> _FlakyStream:
                return self

            def __exit__(self, *args: object) -> bool:
                return False

            def read(self, n: int = -1) -> bytes:
                self._read_calls += 1
                if self.mode == "incomplete":
                    if self._read_calls == 1:
                        return self._buf.read(16)
                    raise http.client.IncompleteRead(b"partial", expected=len(zip_bytes) - 16)
                if self.mode == "timeout":
                    if self._read_calls == 1:
                        return self._buf.read(16)
                    raise socket.timeout("timed out mid-stream")
                return self._buf.read(n)

        def fake_open(*_args: Any, **_kwargs: Any) -> _FlakyStream:
            attempt_num[0] += 1
            if attempt_num[0] == 1:
                return _FlakyStream("incomplete")
            if attempt_num[0] == 2:
                return _FlakyStream("timeout")
            return _FlakyStream("ok")

        dest = self.tmp / "retried.zip"
        with mock.patch.object(pb, "_open_with_safe_redirects", side_effect=fake_open):
            with mock.patch("time.sleep"):
                sess = pb.AuthSession(
                    api_base="https://api.penfield.app",
                    auth_base="https://auth.penfield.app",
                    access_token="tok_" + "retry",
                )
                size, manifest = pb.download_export_atomic(
                    sess,
                    {"id": "j-retry", "file_size_bytes": len(zip_bytes)},
                    dest,
                    console=pb.Console(quiet=True),
                    retries=3,
                )
        self.assertEqual(attempt_num[0], 3)
        self.assertEqual(size, len(zip_bytes))
        self.assertEqual(manifest["schema_version"], "1.0.0")
        self.assertTrue(dest.is_file())
        self.assertEqual(list(self.tmp.glob("*.part")), [])

    def _write_archive(self, name: str, files: dict[str, bytes | str]) -> Path:
        path = self.tmp / name
        with zipfile.ZipFile(path, "w") as zf:
            for member, content in files.items():
                zf.writestr(member, content)
        return path

    def _base_empty_files(self) -> dict[str, bytes | str]:
        return {
            "manifest.json": json.dumps(
                {
                    "schema_version": "1.0.0",
                    "source_tenant_id": "pf_test_tenant",
                    "counts": {
                        "memories": 0,
                        "relationships": 0,
                        "contexts": 0,
                        "artifacts": 0,
                        "documents": 0,
                    },
                }
            ),
            "memories.jsonl": "",
            "relationships.jsonl": "",
            "contexts.jsonl": "",
            "artifacts.jsonl": "",
            "documents.jsonl": "",
        }

    def test_verify_export_zip_validates_manifest_declared_payloads(self) -> None:
        # 1. Full 5-section archive (memory, relationship, context, artifact+blob, doc+blob) passes
        full_zip = self.tmp / "full-valid.zip"
        full_zip.write_bytes(_make_full_export_zip_bytes())
        manifest = pb.verify_export_zip(full_zip)
        self.assertEqual(manifest["counts"]["documents"], 1)

        # 2. Missing required empty JSONL file (documents.jsonl omitted even when count == 0) -> rejected
        files_missing_empty = self._base_empty_files()
        del files_missing_empty["documents.jsonl"]
        p_missing_empty = self._write_archive("missing-empty-jsonl.zip", files_missing_empty)
        with self.assertRaises(pb.BackupError) as ctx:
            pb.verify_export_zip(p_missing_empty)
        self.assertIn("missing required file: documents.jsonl", str(ctx.exception))

        # 3. Missing manifest.json counts dict -> rejected
        files_no_counts = self._base_empty_files()
        files_no_counts["manifest.json"] = json.dumps(
            {"schema_version": "1.0.0", "source_tenant_id": "pf_test_tenant"}
        )
        p_no_counts = self._write_archive("missing-counts.zip", files_no_counts)
        with self.assertRaises(pb.BackupError) as ctx:
            pb.verify_export_zip(p_no_counts)
        self.assertIn("missing counts", str(ctx.exception))

        # 4. Missing a single section count key in manifest.json -> rejected
        files_missing_key = self._base_empty_files()
        files_missing_key["manifest.json"] = json.dumps(
            {
                "schema_version": "1.0.0",
                "source_tenant_id": "pf_test_tenant",
                "counts": {"memories": 0, "relationships": 0, "contexts": 0, "artifacts": 0},
            }
        )
        p_missing_key = self._write_archive("missing-count-key.zip", files_missing_key)
        with self.assertRaises(pb.BackupError) as ctx:
            pb.verify_export_zip(p_missing_key)
        self.assertIn("invalid or missing count for 'documents'", str(ctx.exception))

        # 5. Empty memories.jsonl when manifest declares memories: 1 -> rejected
        files_empty = self._base_empty_files()
        files_empty["manifest.json"] = json.dumps(
            {
                "schema_version": "1.0.0",
                "source_tenant_id": "pf_test_tenant",
                "counts": {
                    "memories": 1,
                    "relationships": 0,
                    "contexts": 0,
                    "artifacts": 0,
                    "documents": 0,
                },
            }
        )
        files_empty["memories.jsonl"] = "   \n"
        p_empty = self._write_archive("empty-payload.zip", files_empty)
        with self.assertRaises(pb.BackupError) as ctx:
            pb.verify_export_zip(p_empty)
        self.assertIn("manifest declares 1, file has 0", str(ctx.exception))

        # 6. Manifest declares 2 memories, payload has only 1 -> rejected
        files_short = self._base_empty_files()
        files_short["manifest.json"] = json.dumps(
            {
                "schema_version": "1.0.0",
                "source_tenant_id": "pf_test_tenant",
                "counts": {
                    "memories": 2,
                    "relationships": 0,
                    "contexts": 0,
                    "artifacts": 0,
                    "documents": 0,
                },
            }
        )
        files_short["memories.jsonl"] = '{"id":"m1","content":"hello"}\n'
        p_short = self._write_archive("short-payload.zip", files_short)
        with self.assertRaises(pb.BackupError) as ctx:
            pb.verify_export_zip(p_short)
        self.assertIn("manifest declares 2, file has 1", str(ctx.exception))

        # 7. Manifest declares 0 memories, payload has 1 -> rejected
        files_extra = self._base_empty_files()
        files_extra["memories.jsonl"] = '{"id":"m1","content":"hello"}\n'
        p_extra = self._write_archive("extra-payload.zip", files_extra)
        with self.assertRaises(pb.BackupError) as ctx:
            pb.verify_export_zip(p_extra)
        self.assertIn("manifest declares 0, file has 1", str(ctx.exception))

        # 8. Zero-count manifest with all 5 empty jsonl files -> accepted (matches empty live account)
        p_zero = self._write_archive("zero-payload.zip", self._base_empty_files())
        manifest = pb.verify_export_zip(p_zero)
        self.assertEqual(manifest["counts"]["memories"], 0)

    def test_verify_export_zip_importer_parity_rejections(self) -> None:
        # 1. Invalid relationship fields (legacy source/target instead of from_id/to_id/relationship_type)
        files_bad_rel = self._base_empty_files()
        files_bad_rel["manifest.json"] = json.dumps(
            {
                "schema_version": "1.0.0",
                "source_tenant_id": "pf_test_tenant",
                "counts": {
                    "memories": 0,
                    "relationships": 1,
                    "contexts": 0,
                    "artifacts": 0,
                    "documents": 0,
                },
            }
        )
        files_bad_rel["relationships.jsonl"] = '{"id":"r1","source":"m1","target":"m2"}\n'
        with self.assertRaises(pb.BackupError) as ctx:
            pb.verify_export_zip(self._write_archive("bad-rel-fields.zip", files_bad_rel))
        self.assertIn("from_id", str(ctx.exception))

        # 2. Self-relationship (including case-insensitive UUID match) -> rejected
        files_self_rel = dict(files_bad_rel)
        files_self_rel["relationships.jsonl"] = (
            '{"id":"r1","from_id":"AAAAAAAA-1111-2222-3333-444444444444",'
            '"to_id":"aaaaaaaa-1111-2222-3333-444444444444","relationship_type":"supports"}\n'
        )
        with self.assertRaises(pb.BackupError) as ctx:
            pb.verify_export_zip(self._write_archive("self-rel.zip", files_self_rel))
        self.assertIn("self-relationships", str(ctx.exception))

        # 3. Duplicate memory IDs -> rejected
        files_dup_id = self._base_empty_files()
        files_dup_id["manifest.json"] = json.dumps(
            {
                "schema_version": "1.0.0",
                "source_tenant_id": "pf_test_tenant",
                "counts": {
                    "memories": 2,
                    "relationships": 0,
                    "contexts": 0,
                    "artifacts": 0,
                    "documents": 0,
                },
            }
        )
        files_dup_id["memories.jsonl"] = (
            '{"id":"m1","content":"one"}\n{"id":"m1","content":"two"}\n'
        )
        with self.assertRaises(pb.BackupError) as ctx:
            pb.verify_export_zip(self._write_archive("dup-mem-id.zip", files_dup_id))
        self.assertIn("duplicate source key", str(ctx.exception))

        # 4. Duplicate case-insensitive UUIDs across memories -> rejected
        files_dup_uuid = dict(files_dup_id)
        files_dup_uuid["memories.jsonl"] = (
            '{"id":"AAAAAAAA-1111-2222-3333-444444444444","content":"one"}\n'
            '{"id":"aaaaaaaa-1111-2222-3333-444444444444","content":"two"}\n'
        )
        with self.assertRaises(pb.BackupError) as ctx:
            pb.verify_export_zip(self._write_archive("dup-uuid.zip", files_dup_uuid))
        self.assertIn("duplicate UUID source key", str(ctx.exception))

        # 5. Missing artifact blob, missing doc blob, size mismatch, sha256 mismatch -> all rejected
        for label, bad_bytes, expected_msg in (
            ("missing-artifact", _make_full_export_zip_bytes(include_artifact_blob=False), "missing blob"),
            ("missing-doc", _make_full_export_zip_bytes(include_doc_blob=False), "missing blob"),
            ("bad-doc-size", _make_full_export_zip_bytes(doc_size_override=9999), "size_bytes"),
            ("bad-doc-sha", _make_full_export_zip_bytes(doc_sha256_override="0" * 64), "sha256"),
        ):
            with self.subTest(case=label):
                p = self.tmp / f"{label}.zip"
                p.write_bytes(bad_bytes)
                with self.assertRaises(pb.BackupError) as ctx:
                    pb.verify_export_zip(p)
                self.assertIn(expected_msg, str(ctx.exception))

        # 6. Duplicate ZIP member name -> rejected
        dup_member = self.tmp / "dup-member.zip"
        with zipfile.ZipFile(dup_member, "w") as zf:
            for k, v in self._base_empty_files().items():
                zf.writestr(k, v)
            zf.writestr("memories.jsonl", "")
        with self.assertRaises(pb.BackupError) as ctx:
            pb.verify_export_zip(dup_member)
        self.assertIn("duplicate member names", str(ctx.exception))

        # 7. Duplicate JSON key and NaN constant -> rejected
        files_dup_json = self._base_empty_files()
        files_dup_json["manifest.json"] = (
            '{"schema_version":"1.0.0","schema_version":"1.0.0","source_tenant_id":"t","counts":{}}'
        )
        with self.assertRaises(pb.BackupError) as ctx:
            pb.verify_export_zip(self._write_archive("dup-json-key.zip", files_dup_json))
        self.assertIn("duplicate JSON field", str(ctx.exception))

        files_nan = self._base_empty_files()
        files_nan["manifest.json"] = json.dumps(
            {
                "schema_version": "1.0.0",
                "source_tenant_id": "pf_test_tenant",
                "counts": {
                    "memories": 1,
                    "relationships": 0,
                    "contexts": 0,
                    "artifacts": 0,
                    "documents": 0,
                },
            }
        )
        files_nan["memories.jsonl"] = '{"id":"m1","content":"ok","confidence":NaN}\n'
        with self.assertRaises(pb.BackupError) as ctx:
            pb.verify_export_zip(self._write_archive("nan-json.zip", files_nan))
        self.assertIn("invalid JSON number", str(ctx.exception))

    def test_missing_document_blob_preserves_keep_and_exact_latest_zip(self) -> None:
        bad_zip = _make_full_export_zip_bytes(include_doc_blob=False)
        good_zip = _make_full_export_zip_bytes(include_doc_blob=True)

        def bad_handler(req: http.server.BaseHTTPRequestHandler) -> None:
            if req.path == "/api/v2/exports" and req.command == "POST":
                _send_json(
                    req, 202, {"status": "success", "data": {"id": "j-missing-doc", "status": "ready"}}
                )
            elif req.path == "/api/v2/exports/j-missing-doc/download":
                req.send_response(200)
                req.send_header("Content-Type", "application/zip")
                req.send_header("Content-Length", str(len(bad_zip)))
                req.send_header("Connection", "close")
                req.end_headers()
                req.wfile.write(bad_zip)
            else:
                _send_json(req, 404, {})

        with _LocalServer(bad_handler) as srv:
            with self.isolated_env():
                pb.save_auth("cid", "tok_" + "bad", "rt", api_base=srv.url, auth_base=srv.url)

                # 1. Directory mode with --keep 1 preserves prior valid backup untouched
                out_dir = self.tmp / "keep1-preserve"
                out_dir.mkdir()
                prior = out_dir / "penfield-backup-20260101-000000.zip"
                prior.write_bytes(good_zip)
                with self.assertRaises(pb.BackupError) as ctx:
                    pb.main(
                        [
                            "--api-base",
                            srv.url,
                            "--auth-base",
                            srv.url,
                            "-o",
                            str(out_dir),
                            "--keep",
                            "1",
                            "--quiet",
                        ]
                    )
                self.assertIn("missing blob", str(ctx.exception))
                self.assertTrue(prior.exists())
                self.assertEqual(prior.read_bytes(), good_zip)
                self.assertEqual(list(out_dir.glob("*.part")), [])

                # 2. Exact -o latest.zip mode does NOT overwrite existing valid latest.zip
                latest = self.tmp / "latest.zip"
                latest.write_bytes(good_zip)
                with self.assertRaises(pb.BackupError) as ctx:
                    pb.main(
                        [
                            "--api-base",
                            srv.url,
                            "--auth-base",
                            srv.url,
                            "-o",
                            str(latest),
                            "--quiet",
                        ]
                    )
                self.assertIn("missing blob", str(ctx.exception))
                self.assertEqual(latest.read_bytes(), good_zip)
                self.assertEqual(list(self.tmp.glob("*.part")), [])

    def test_poll_401_refresh_and_api_key_reexchange_respect_deadline(self) -> None:
        # 1. API-key mode: poll returns 401 -> /api/v2/auth/token hangs -> bounded by --timeout
        def api_key_401_handler(req: http.server.BaseHTTPRequestHandler) -> None:
            if req.path == "/api/v2/auth/token":
                threading.Event().wait(0.6)
                _send_json(req, 200, {"status": "success", "data": {"access_token": "jwt_" + "late"}})
            else:
                _send_json(req, 401, {"status": "error", "error": {"message": "expired"}})

        with _LocalServer(api_key_401_handler) as srv:
            sess = pb.AuthSession(
                api_base=srv.url,
                auth_base=srv.url,
                access_token="jwt_" + "old",
                api_key="tm_" + "p_deadline_reex_key",
                auth_mode="api_key",
            )
            start = time.monotonic()
            with mock.patch("time.sleep"):
                with self.assertRaises(pb.BackupError) as ctx:
                    pb.poll_export_job(
                        sess,
                        {"id": "j-401-ak", "status": "pending"},
                        timeout=0.15,
                        console=pb.Console(quiet=True),
                    )
            elapsed = time.monotonic() - start
            self.assertIn("timed out", str(ctx.exception))
            self.assertLess(elapsed, 0.5)

        # 2. OAuth mode: poll returns 401 -> /oauth/token hangs -> bounded by --timeout
        def oauth_401_handler(req: http.server.BaseHTTPRequestHandler) -> None:
            if req.path == "/oauth/token":
                threading.Event().wait(0.6)
                _send_json(req, 200, {"access_token": "tok_" + "late", "refresh_token": "rt_" + "2"})
            else:
                _send_json(req, 401, {"status": "error", "error": {"message": "expired"}})

        with _LocalServer(oauth_401_handler) as srv:
            sess = pb.AuthSession(
                api_base=srv.url,
                auth_base=srv.url,
                access_token="tok_" + "old",
                refresh_token="rt_" + "1",
                client_id="cid-1",
                auth_mode="oauth",
            )
            start = time.monotonic()
            with mock.patch("time.sleep"):
                with self.assertRaises(pb.BackupError) as ctx:
                    pb.poll_export_job(
                        sess,
                        {"id": "j-401-oa", "status": "pending"},
                        timeout=0.15,
                        console=pb.Console(quiet=True),
                    )
            elapsed = time.monotonic() - start
            self.assertIn("timed out", str(ctx.exception))
            self.assertLess(elapsed, 0.5)

    def test_try_refresh_raises_timeout_when_deadline_capped_socket_times_out_early(self) -> None:
        # 1. Direct TimeoutError while capped by deadline raises TimeoutExceededError even before monotonic >= deadline
        def raise_direct_timeout(*_args: Any, **_kwargs: Any) -> Any:
            try:
                raise TimeoutError("timed out")
            except TimeoutError as cause:
                raise pb.NetworkError("Connection failed: timed out") from cause

        with mock.patch.object(pb.time, "monotonic", side_effect=[100.0, 100.14]):
            with mock.patch.object(pb, "http_json", side_effect=raise_direct_timeout):
                with self.assertRaises(pb.TimeoutExceededError):
                    pb.try_refresh("https://auth.penfield.app", "cid-1", "rt-1", deadline=100.15)

        # 2. URLError wrapping socket.timeout while capped by deadline also raises TimeoutExceededError
        def raise_urlerror_timeout(*_args: Any, **_kwargs: Any) -> Any:
            try:
                raise urllib.error.URLError(socket.timeout("timed out"))
            except urllib.error.URLError as cause:
                raise pb.NetworkError("Network error: timed out") from cause

        with mock.patch.object(pb.time, "monotonic", side_effect=[100.0, 100.14]):
            with mock.patch.object(pb, "http_json", side_effect=raise_urlerror_timeout):
                with self.assertRaises(pb.TimeoutExceededError):
                    pb.try_refresh("https://auth.penfield.app", "cid-1", "rt-1", deadline=100.15)

        # 3. Non-timeout NetworkError before deadline still returns None
        def raise_refused(*_args: Any, **_kwargs: Any) -> Any:
            try:
                raise ConnectionRefusedError("refused")
            except ConnectionRefusedError as cause:
                raise pb.NetworkError("Connection failed: refused") from cause

        with mock.patch.object(pb.time, "monotonic", side_effect=[100.0, 100.05]):
            with mock.patch.object(pb, "http_json", side_effect=raise_refused):
                self.assertIsNone(
                    pb.try_refresh("https://auth.penfield.app", "cid-1", "rt-1", deadline=100.15)
                )

        # 4. TimeoutError when NOT capped by deadline (remaining > HTTP_TIMEOUT) still returns None
        with mock.patch.object(pb.time, "monotonic", side_effect=[100.0, 130.0]):
            with mock.patch.object(pb, "http_json", side_effect=raise_direct_timeout):
                self.assertIsNone(
                    pb.try_refresh(
                        "https://auth.penfield.app",
                        "cid-1",
                        "rt-1",
                        deadline=100.0 + pb.HTTP_TIMEOUT + 60.0,
                    )
                )

    def test_five_same_second_publications_with_keep_two_retain_4_and_5(self) -> None:
        pub_num = [0]

        def make_numbered_zip(n: int) -> bytes:
            buf = io.BytesIO()
            manifest = {
                "schema_version": "1.0.0",
                "source_tenant_id": "pf_test_tenant",
                "source_user_id": "00000000-0000-0000-0000-000000000001",
                "counts": {
                    "memories": 1,
                    "relationships": 0,
                    "contexts": 0,
                    "artifacts": 0,
                    "documents": 0,
                },
            }
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("manifest.json", json.dumps(manifest))
                zf.writestr(
                    "memories.jsonl",
                    json.dumps({"id": f"m-{n}", "content": f"pub-{n}", "memory_type": "fact"}) + "\n",
                )
                zf.writestr("relationships.jsonl", "")
                zf.writestr("contexts.jsonl", "")
                zf.writestr("artifacts.jsonl", "")
                zf.writestr("documents.jsonl", "")
            return buf.getvalue()

        def handler(req: http.server.BaseHTTPRequestHandler) -> None:
            body = make_numbered_zip(pub_num[0])
            req.send_response(200)
            req.send_header("Content-Type", "application/zip")
            req.send_header("Content-Length", str(len(body)))
            req.send_header("Connection", "close")
            req.end_headers()
            req.wfile.write(body)

        out_dir = self.tmp / "same-sec-five"
        out_dir.mkdir()
        fixed_now = lambda: time.strptime("20261223-120000", "%Y%m%d-%H%M%S")  # noqa: E731

        with _LocalServer(handler) as srv:
            sess = pb.AuthSession(api_base=srv.url, auth_base=srv.url, access_token="tok_" + "five")
            for idx in range(1, 6):
                pub_num[0] = idx
                pb.publish_export_backup(
                    sess,
                    {"id": f"j-{idx}", "status": "ready"},
                    out_dir / "penfield-backup-20261223-120000.zip",
                    rotation_dir=out_dir,
                    keep=2,
                    console=pb.Console(quiet=True),
                    retries=1,
                    now_func=fixed_now,
                )

        remaining = sorted(out_dir.glob("penfield-backup-*.zip"), key=pb._backup_sort_key)
        self.assertEqual(
            [p.name for p in remaining],
            [
                "penfield-backup-20261223-120000-4.zip",
                "penfield-backup-20261223-120000-5.zip",
            ],
        )
        pubs = []
        for p in remaining:
            with zipfile.ZipFile(p, "r") as zf:
                pubs.append(json.loads(zf.read("memories.jsonl").decode("utf-8").strip())["content"])
        self.assertEqual(pubs, ["pub-4", "pub-5"])

    def test_oauth_device_code_rfc8628_backoff_and_no_premature_expiry_poll(self) -> None:
        clock = [0.0]
        sleeps: list[float] = []
        poll_times: list[float] = []

        def fake_monotonic() -> float:
            return clock[0]

        def fake_sleep(sec: float) -> None:
            sleeps.append(sec)
            clock[0] += sec

        def fake_http_json_retry(url: str, **_kwargs: Any) -> tuple[int, Any, dict[str, str]]:
            self.assertTrue(url.endswith("/oauth/device_authorization"))
            return (
                200,
                {
                    "device_code": "dev_" + "rfc8628_code",
                    "user_code": "WXYZ-9999",
                    "verification_uri": "https://portal.penfield.app/device",
                    "interval": 5,
                    "expires_in": 17,
                },
                {},
            )

        def fake_http_json(url: str, **_kwargs: Any) -> tuple[int, Any, dict[str, str]]:
            self.assertTrue(url.endswith("/oauth/token"))
            poll_times.append(clock[0])
            if len(poll_times) == 1:
                raise pb.NetworkError("Connection timed out")
            return 400, {"error": "authorization_pending"}, {}

        with mock.patch.object(pb, "http_json_retry", side_effect=fake_http_json_retry):
            with mock.patch.object(pb, "http_json", side_effect=fake_http_json):
                with mock.patch("webbrowser.open", return_value=False):
                    with mock.patch.object(pb.time, "monotonic", side_effect=fake_monotonic):
                        with mock.patch.object(pb.time, "sleep", side_effect=fake_sleep):
                            with self.assertRaises(pb.BackupError) as ctx:
                                pb.device_code_flow(
                                    "https://auth.penfield.app",
                                    "cid-rfc",
                                    pb.Console(quiet=True),
                                )
        self.assertIn("timed out", str(ctx.exception))
        # Must sleep 5s before poll 1 (t=5), INCREASE interval to 10s after NetworkError (t=15),
        # and MUST NOT sleep 2s or issue a premature 3rd poll at t=17!
        self.assertEqual(sleeps, [5.0, 10.0])
        self.assertEqual(poll_times, [5.0, 15.0])

    def test_verify_export_zip_rejects_malformed_or_non_object_jsonl_lines(self) -> None:
        files_bad = self._base_empty_files()
        files_bad["manifest.json"] = json.dumps(
            {
                "schema_version": "1.0.0",
                "source_tenant_id": "pf_test_tenant",
                "counts": {
                    "memories": 1,
                    "relationships": 0,
                    "contexts": 0,
                    "artifacts": 0,
                    "documents": 0,
                },
            }
        )
        files_bad["memories.jsonl"] = "not valid json\n"
        with self.assertRaises(pb.BackupError) as ctx:
            pb.verify_export_zip(self._write_archive("bad-jsonl.zip", files_bad))
        self.assertIn("memories.jsonl line 1", str(ctx.exception))

        files_non_obj = dict(files_bad)
        files_non_obj["memories.jsonl"] = "[1, 2, 3]\n"
        with self.assertRaises(pb.BackupError) as ctx:
            pb.verify_export_zip(self._write_archive("non-obj-jsonl.zip", files_non_obj))
        self.assertIn("expected a JSON object", str(ctx.exception))

    def test_keep_rotation_is_account_scoped_and_preserves_other_or_unidentifiable_backups(self) -> None:
        out_dir = self.tmp / "shared-accounts"
        out_dir.mkdir()

        # Account A older backups
        acct_a_old1 = out_dir / "penfield-backup-20260101-000000.zip"
        acct_a_old2 = out_dir / "penfield-backup-20260102-000000.zip"
        acct_a_old1.write_bytes(_make_valid_export_zip_bytes(tenant_id="pf_acct_a", user_id="user_a"))
        acct_a_old2.write_bytes(_make_valid_export_zip_bytes(tenant_id="pf_acct_a", user_id="user_a"))

        # Account B backups in the SAME directory
        acct_b_1 = out_dir / "penfield-backup-20260101-000001.zip"
        acct_b_2 = out_dir / "penfield-backup-20260102-000001.zip"
        acct_b_1.write_bytes(_make_valid_export_zip_bytes(tenant_id="pf_acct_b", user_id="user_b"))
        acct_b_2.write_bytes(_make_valid_export_zip_bytes(tenant_id="pf_acct_b", user_id="user_b"))

        # Unidentifiable archive (corrupt or missing identity fields)
        unidentifiable = out_dir / "penfield-backup-20260101-000002.zip"
        unidentifiable.write_bytes(b"not a manifest archive")

        # Account A newest backup
        acct_a_new = out_dir / "penfield-backup-20260103-000000.zip"
        acct_a_new.write_bytes(_make_valid_export_zip_bytes(tenant_id="pf_acct_a", user_id="user_a"))

        removed = pb.prune_old_backups(out_dir, keep=2, newest_path=acct_a_new)
        self.assertEqual([p.name for p in removed], [acct_a_old1.name])
        self.assertFalse(acct_a_old1.exists())
        self.assertTrue(acct_a_old2.exists())
        self.assertTrue(acct_a_new.exists())
        # Account B and unidentifiable files MUST NOT be touched!
        self.assertTrue(acct_b_1.exists())
        self.assertTrue(acct_b_2.exists())
        self.assertTrue(unidentifiable.exists())

        # If newest archive itself has no account identity, prune NOTHING!
        no_id_new = out_dir / "penfield-backup-20260104-000000.zip"
        with zipfile.ZipFile(no_id_new, "w") as zf:
            zf.writestr("manifest.json", json.dumps({"schema_version": "1.0.0", "counts": {}}))
        removed_none = pb.prune_old_backups(out_dir, keep=1, newest_path=no_id_new)
        self.assertEqual(removed_none, [])
        self.assertTrue(acct_a_old2.exists())
        self.assertTrue(acct_a_new.exists())

    def test_rotation_unlink_failure_raises_error_after_preserving_new_backup(self) -> None:
        out_dir = self.tmp / "unlink-fail"
        out_dir.mkdir()
        old_backup = out_dir / "penfield-backup-20260101-000000.zip"
        old_backup.write_bytes(_make_valid_export_zip_bytes())
        zip_bytes = _make_valid_export_zip_bytes()

        def handler(req: http.server.BaseHTTPRequestHandler) -> None:
            if req.path == "/api/v2/exports" and req.command == "POST":
                _send_json(req, 202, {"status": "success", "data": {"id": "j-rot", "status": "ready"}})
            elif req.path == "/api/v2/exports/j-rot/download":
                req.send_response(200)
                req.send_header("Content-Type", "application/zip")
                req.send_header("Content-Length", str(len(zip_bytes)))
                req.send_header("Connection", "close")
                req.end_headers()
                req.wfile.write(zip_bytes)
            else:
                _send_json(req, 404, {})

        real_unlink = Path.unlink

        def flaky_unlink(self_path: Path, *args: Any, **kwargs: Any) -> None:
            if self_path.name == old_backup.name:
                raise PermissionError("simulated read-only old backup")
            real_unlink(self_path, *args, **kwargs)

        with _LocalServer(handler) as srv:
            with self.isolated_env():
                pb.save_auth("cid", "tok_" + "rot", "rt", api_base=srv.url, auth_base=srv.url)
                with mock.patch.object(Path, "unlink", flaky_unlink):
                    with self.assertRaises(pb.BackupError) as ctx:
                        pb.main(
                            [
                                "--api-base",
                                srv.url,
                                "--auth-base",
                                srv.url,
                                "-o",
                                str(out_dir),
                                "--keep",
                                "1",
                                "--quiet",
                            ]
                        )
        msg = str(ctx.exception)
        self.assertIn("failed to prune 1 older backup(s)", msg)
        self.assertIn(old_backup.name, msg)
        # New backup MUST remain safely published on disk!
        published = sorted(out_dir.glob("penfield-backup-*.zip"))
        self.assertEqual(len(published), 2)
        for zp in published:
            with zipfile.ZipFile(zp, "r") as zf:
                self.assertIsNone(zf.testzip())


if __name__ == "__main__":
    unittest.main()
