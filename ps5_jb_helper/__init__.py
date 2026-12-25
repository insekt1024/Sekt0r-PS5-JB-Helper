"""Main package init for PS5 Jailbreak Helper."""
# Re-export key modules for backward compatibility
from ps5_jb_helper.config import load_config, DEFAULT_CONFIG, active_console, validate_config, save_config, CFG
from ps5_jb_helper.dns import DNSServer, DNSHandler, build_query_packet
from ps5_jb_helper.http import WebServer, ExploitHandler, map_path, create_servers
from ps5_jb_helper.download import download_file, DownloadError, check_for_updates
from ps5_jb_helper.cert import ensure_cert, generate_self_signed_cert, verify_cert, get_cert_paths
from ps5_jb_helper.network import list_interfaces, pick_default_interface, port_owner, run_elevated, set_static_ip, set_dhcp, add_firewall_rules
from ps5_jb_helper.utils import setup_logging, verify_www, compute_required_files, create_manifest, QueueHandler
from ps5_jb_helper.orchestrator import download_all
from ps5_jb_helper.selftest import self_test, run_self_test
from ps5_jb_helper.i18n import I18n, create_i18n
from ps5_jb_helper.dependency_updater import check_all_deps, DepChange, UpdateReport

# Constants (computed from config)
from pathlib import Path
import sys

def _get_base() -> Path:
    if getattr(sys, "frozen", False):
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
    return Path(__file__).resolve().parent.parent

BASE = _get_base()
WWW = BASE / "www"
ASSETS = BASE / "assets"
MANIFEST = BASE / "manifest.json"
LOG_FILE = BASE / "ps5_jb_helper.log"

EXPLOIT_REPO = CFG["upstream"]["exploit_repo"]
EXPLOIT_REF = CFG["upstream"]["exploit_ref"]
FTPSRV_SHA256 = CFG["upstream"]["ftpsrv_sha256"]

REQUIRED_FILES = compute_required_files(CFG)

# Constants derived from CFG (mirror ps5_jb_helper.py for cross-module use).
_NET = CFG["network"]
GUIDE_DOMAINS = tuple(_NET["guide_domains"])
BLOCK_DOMAINS = tuple(_NET["block_domains"])
UPSTREAM_DNS = tuple(_NET["upstream_dns"])
DNS_PORT = _NET["dns_port"]
HTTP_PORT = _NET["http_port"]
HTTPS_PORT = _NET["https_port"]
STATIC_IP = _NET["static_ip"]
STATIC_MASK = _NET["static_mask"]
PS5_IP = _NET["ps5_ip"]


__all__ = [
    "load_config", "DEFAULT_CONFIG", "validate_config", "save_config", "CFG",
    "DNSServer", "DNSHandler", "build_query_packet",
    "WebServer", "ExploitHandler", "map_path", "create_servers",
    "download_file", "DownloadError", "check_for_updates",
    "ensure_cert", "generate_self_signed_cert", "verify_cert", "get_cert_paths",
    "list_interfaces", "pick_default_interface", "port_owner", "run_elevated", "set_static_ip", "set_dhcp", "add_firewall_rules",
    "setup_logging", "verify_www", "compute_required_files", "create_manifest", "QueueHandler",
    "download_all",
    "self_test", "run_self_test",
    "I18n", "create_i18n",
    "check_all_deps", "DepChange", "UpdateReport",
    "BASE", "WWW", "ASSETS", "MANIFEST", "LOG_FILE",
    "EXPLOIT_REPO", "EXPLOIT_REF", "FTPSRV_SHA256",
    "REQUIRED_FILES",
    "GUIDE_DOMAINS", "BLOCK_DOMAINS", "UPSTREAM_DNS",
    "DNS_PORT", "HTTP_PORT", "HTTPS_PORT",
    "STATIC_IP", "STATIC_MASK", "PS5_IP",
]

__version__ = "2.3.0"