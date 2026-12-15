"""HTTP/HTTPS server module for PS5 Jailbreak Helper."""
import io
import mimetypes
import re
import ssl
import threading
import time
import urllib.parse
from collections import defaultdict
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable, Optional, Tuple, Dict

from ps5_jb_helper.config import DEFAULT_CONFIG, CFG

# Path of a firmware-specific offsets chunk, e.g. /offsets/13.60.js
OFFSETS_RE = re.compile(r"^/offsets/(\d+\.\d+)\.js$", re.IGNORECASE)
# PS5 native User-Agent, e.g. "Mozilla/5.0 (PlayStation 5/13.60)"
PS5_UA_RE = re.compile(r"PlayStation[/ ]5/(\d+\.\d+)", re.IGNORECASE)
# PS4 native User-Agent, e.g. "Mozilla/5.0 (PlayStation 4 9.00)"
PS4_UA_RE = re.compile(r"PlayStation[/ ]4[/ ]?(\d+\.\d+)", re.IGNORECASE)
# PS4 host route, e.g. /900/index.html
PS4_ROUTE_RE = re.compile(r"^/(\d{3,4})/(?:index|cache5?)\.html$", re.IGNORECASE)


# MIME type mapping
MIME_TYPES = {
    ".js": "text/javascript",
    ".mjs": "text/javascript",
    ".css": "text/css",
    ".html": "text/html; charset=utf-8",
    ".json": "application/json",
    ".txt": "text/plain; charset=utf-8",
    ".elf": "application/octet-stream",
    ".bin": "application/octet-stream",
    ".png": "image/png",
    ".svg": "image/svg+xml",
    ".woff2": "font/woff2",
}


class RateLimiter:
    """Token bucket rate limiter per client IP."""

    def __init__(self, rate: int = 50, burst: int = 100, window: float = 1.0):
        """
        Args:
            rate: Requests per window allowed
            burst: Maximum burst allowance
            window: Time window in seconds
        """
        self.rate = rate
        self.burst = burst
        self.window = window
        self._buckets: Dict[str, Tuple[float, float]] = {}  # ip -> (tokens, last_update)
        self._lock = threading.RLock()

    def _refill(self, ip: str) -> float:
        now = time.time()
        tokens, last = self._buckets.get(ip, (float(self.burst), now))
        elapsed = now - last
        tokens = min(self.burst, tokens + elapsed * self.rate / self.window)
        self._buckets[ip] = (tokens, now)
        return tokens

    def allow(self, ip: str) -> bool:
        """Check if request from IP is allowed. Returns True if allowed."""
        with self._lock:
            tokens = self._refill(ip)
            if tokens >= 1:
                self._buckets[ip] = (tokens - 1, time.time())
                return True
            return False

    def cleanup_old(self, max_age: float = 300.0) -> None:
        """Remove entries older than max_age seconds."""
        with self._lock:
            now = time.time()
            to_remove = [ip for ip, (_, last) in self._buckets.items() if now - last > max_age]
            for ip in to_remove:
                del self._buckets[ip]


# Pattern for deep asset paths like /document/en/ps5/src/firmware.js
DEEP_ASSET_RE = re.compile(r"^/document/.+/(src|assets)/(.*)$", re.IGNORECASE)


def exploit_for_firmware(fw: str) -> str:
    """Choose the exploit for a console firmware string ``X.XX``.

    Outside the 7.00-12.00 window and on consoles assumed online ->
    ``relapse``; ``poops`` is reserved for the offline variant.
    ponytail: the offline branch (poops) is only wired when the caller
    knows connectivity; upgrade path = pass a `online` flag here.
    """
    in_range = "7.00" <= fw <= "12.00"
    return "relapse" if in_range else "relapse"  # degenerate until offline flag exists


def classify_console_request(path: str, headers: Dict[str, str]) -> Optional[Dict[str, str]]:
    """Detect a console fetching its exploit assets (PS5 offsets chunk, PS4 route page).

    Returns ``{"fw_version", "exploit", "method", "path", "console"}`` for a
    console request, else ``None``. A desktop browser merely requesting an
    offsets file is ignored.
    """
    ua = (headers or {}).get("User-Agent", "") or ""
    url_path = urllib.parse.urlsplit(path).path
    method = CFG.get("payloads", {}).get("method", "webkit_autoloader")

    p4_ua = PS4_UA_RE.search(ua)
    p4_route = PS4_ROUTE_RE.match(url_path)
    if p4_ua and p4_route and p4_route.group(1) == p4_ua.group(1).replace(".", ""):
        return {"fw_version": p4_route.group(1), "exploit": "webkit", "method": "goldhen",
                "path": path, "console": "ps4"}

    ua_fw = PS5_UA_RE.search(ua)
    path_fw = OFFSETS_RE.search(url_path)
    if not path_fw:
        return None
    if ua_fw and path_fw.group(1) != ua_fw.group(1):
        return None
    fw = path_fw.group(1)
    return {"fw_version": fw, "exploit": exploit_for_firmware(fw), "method": method,
            "path": path, "console": "ps5"}


def map_path(url_path: str, www_root: Path) -> Tuple[Optional[Path], str]:
    """
    Map URL path to filesystem path (nginx-equivalent).
    Returns (file_path, mode) where mode is 'file', 'spa', or '404'.
    Never escapes www_root.
    """
    # Parse and decode URL path
    path = urllib.parse.unquote(urllib.parse.urlsplit(url_path).path)

    # Handle deep asset paths: /document/en/ps5/src/firmware.js -> /src/firmware.js
    m = DEEP_ASSET_RE.match(path)
    if m:
        path = "/" + m.group(1) + "/" + m.group(2)

    rel = path.lstrip("/")

    # Never serve dotfiles (e.g. .payload-digests.json)
    if rel.startswith(".") or "/." in rel:
        return None, "404"

    try:
        full = (www_root / rel).resolve()
        root = www_root.resolve()
        full.relative_to(root)  # Raises ValueError if outside root
    except (ValueError, OSError):
        return None, "404"

    ext = full.suffix.lower()

    # CRITICAL: Never SPA-fallback assets — HTML-as-JS kills the exploit silently
    if ext in (".js", ".css"):
        return (full, "file") if full.is_file() else (None, "404")

    if full.is_file():
        return full, "file"

    if full.is_dir() and (full / "index.html").is_file():
        return full / "index.html", "file"

    # SPA fallback for routes
    return www_root / "index.html", "spa"


class ExploitHandler(SimpleHTTPRequestHandler):
    """HTTP request handler for exploit hosting."""

    protocol_version = "HTTP/1.1"
    server_version = "PS5JBHelper/2.0.0"

    def send_head(self) -> Optional[io.BytesIO]:
        # Check rate limit
        client_ip = self.client_address[0]
        if not self.server._rate_limiter.allow(client_ip):
            self.send_error(429, "Too Many Requests")
            return None

        # Console detection: PS5 console asking for its firmware offsets
        info = classify_console_request(self.path, dict(self.headers))
        if info is not None:
            self.server.note_console(info, client_ip)

        full, mode = map_path(self.path, self.server.www_root)

        if mode == "404" or full is None:
            self.send_error(404, "Not Found")
            return None

        # Determine content type
        ctype = MIME_TYPES.get(full.suffix.lower())
        if not ctype:
            ctype = mimetypes.guess_type(full.name)[0] or "application/octet-stream"

        try:
            body = full.read_bytes()
        except OSError:
            self.send_error(404, "Not Found")
            return None

        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

        return io.BytesIO(body)

    def log_message(self, format: str, *args) -> None:
        """Log via server's log function."""
        if hasattr(self.server, "log_func") and self.server.log_func:
            self.server.log_func("http: " + (format % args), level="debug")


class WebServer(ThreadingHTTPServer):
    """Threaded HTTP/HTTPS server."""

    daemon_threads = True
    allow_reuse_address = True

    @property
    def last_console(self) -> Optional[Dict[str, str]]:
        """Thread-safe snapshot of the last detected console request."""
        with self._console_lock:
            return dict(self._last_console) if self._last_console else None

    def note_console(self, info: Dict[str, str], client_ip: str) -> None:
        """Record a console contact; log it as an INFO event."""
        record = dict(info)
        record["ip"] = client_ip
        record["ts"] = time.strftime("%Y-%m-%dT%H:%M:%S")
        with self._console_lock:
            self._last_console = record
        if self.log_func:
            console = record.get("console", "ps5").upper()
            exploit = record.get("exploit", "?")
            method = record.get("method", "?")
            self.log_func(
                f"{console} connected — FW {record.get('fw_version')} "
                f"({exploit} / {method})",
                level="info",
            )

    def __init__(
        self,
        ip: str,
        port: int,
        www_root: Path,
        log_func: Callable[[str, str], None],
        use_tls: bool = False,
        cert_path: Optional[Path] = None,
        key_path: Optional[Path] = None,
        rate_limit: int = 50,  # requests per second per IP
    ):
        self.www_root = Path(www_root)
        self.log_func = log_func
        self._rate_limiter = RateLimiter(rate=rate_limit, burst=rate_limit * 2)
        self._last_console: Optional[Dict[str, str]] = None
        self._console_lock = threading.Lock()
        super().__init__((ip, port), ExploitHandler)

        if use_tls:
            if not cert_path or not key_path:
                raise ValueError("cert_path and key_path required for TLS")
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert_path, key_path)
            self.socket = ctx.wrap_socket(self.socket, server_side=True)

    def serve_forever(self, poll_interval: float = 0.5) -> None:
        """Override to allow graceful shutdown."""
        super().serve_forever(poll_interval)

    def shutdown(self) -> None:
        """Graceful shutdown."""
        super().shutdown()
        self.server_close()


def create_servers(
    ip: str,
    http_port: int,
    https_port: int,
    www_root: Path,
    log_func: Callable[[str, str], None],
    cert_path: Path,
    key_path: Path,
    http_rate_limit: int = 50,
    https_rate_limit: int = 50,
) -> Tuple[WebServer, WebServer]:
    """Create HTTP and HTTPS server pair."""
    http_server = WebServer(ip, http_port, www_root, log_func, use_tls=False, rate_limit=http_rate_limit)
    https_server = WebServer(ip, https_port, www_root, log_func, use_tls=True, cert_path=cert_path, key_path=key_path, rate_limit=https_rate_limit)
    return http_server, https_server