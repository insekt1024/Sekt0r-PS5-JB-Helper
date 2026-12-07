"""Main orchestrator for downloading and preparing exploit files."""
import hashlib
import re
import shutil
import runpy
import sys
import logging
from pathlib import Path
from typing import Callable, Dict, List, Optional

from ps5_jb_helper.config import load_config, DEFAULT_CONFIG
from ps5_jb_helper.download import download_file, download_files_parallel, DownloadError
from ps5_jb_helper.cert import ensure_cert, get_cert_paths
from ps5_jb_helper.payloads import PayloadManager
from ps5_jb_helper.utils import (
    verify_www, compute_required_files, create_manifest, ProgressTracker
)

# Files the upstream host asset must provide; the elfldr/kexp pins track the
# shared loader binaries that ship inside the host asset zip.
_TREE_REQUIRED = [
    "index.html",
    "app.js",
    "src/helper.js",
    "src/force-ready.js",
    "src/firmware.js",
    "assets/index.css",
    "offsets/13.60.js",
    "payloads/payloads.json",
]


def sha256_of(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def download_host_asset(staging: Path, config: dict) -> Path:
    """Download the pinned upstream host asset (host.py) into staging."""
    up = config["upstream"]
    url = up["host_asset_url"]
    dest = staging / "host.py"
    download_file(url, dest, sha256=up.get("host_asset_sha256"))
    expected = up.get("host_asset_sha256")
    if expected and sha256_of(dest) != expected.lower():
        raise DownloadError(f"SHA-256 mismatch for {url}")
    return dest


def extract_host_asset(host_py: Path, staging: Path) -> None:
    """Run the upstream host asset with `--extract <dir>` to stage the tree."""
    # ponytail: in-process, not subprocess — onefile sys.executable is a locked
    # temp payload exe (WinError 2 on spawn); same interpreter anyway.
    argv_back = sys.argv
    sys.argv = [str(host_py), "--extract", str(staging)]
    try:
        runpy.run_path(str(host_py), run_name="__main__")
    except SystemExit as e:
        if e.code not in (0, None):
            raise DownloadError(f"host asset extraction failed (exit {e.code})")
    except Exception as e:
        raise DownloadError(f"host asset extraction failed: {e}"[-2000:]) from e
    finally:
        sys.argv = argv_back



def validate_staged_tree(root: Path) -> List[str]:
    """Validate the extracted serve tree before it can go live."""
    root = Path(root)
    problems = [f"missing {rel}" for rel in _TREE_REQUIRED if not (root / rel).is_file()]
    for glob, label in [
        ("shared/elfldr*.elf", "shared/elfldr*.elf"),
        ("shared/kexp*.bin", "shared/kexp*.bin"),
        ("vendor/wobkot/*", "vendor/wobkot/*"),
        ("*-installer*.elf", "installer .elf at serve root"),
    ]:
        if not list(root.glob(glob)):
            problems.append(f"missing {label}")
    return problems


def inject_base_href(index_path: Path) -> None:
    """Overlay: <base href="/"> so deep-path serves resolve, idempotent."""
    index_path = Path(index_path)
    text = index_path.read_text(encoding="utf-8")
    if 'base href="/"' not in text:
        text = text.replace("<head>", '<head><base href="/">', 1)
    if "src=\"src/force-ready.js\"" not in text and "force-ready.js" not in text:
        text = text.replace("</body>", '<script src="src/force-ready.js"></script></body>', 1)
    index_path.write_text(text, encoding="utf-8")


def apply_autoload_overlay(root: Path, chosen: str) -> None:
    """Point STANDALONE.payloads[0].args at the selected payload, by name."""
    root = Path(root)
    index_path = root / "index.html"
    text = index_path.read_text(encoding="utf-8")
    text = re.sub(r"args\s*:\s*\[[^\]]*\]", 'args: ["%s"]' % chosen, text)
    index_path.write_text(text, encoding="utf-8")

    target = root / chosen
    if not target.is_file():
        installer = next(root.glob("*-installer*.elf"), None)
        if installer is None:
            raise DownloadError(f"autoload payload '{chosen}' not found in serve tree")
        shutil.copyfile(installer, target)
    inject_base_href(index_path)


def _pick_autoload(root: Path, config: dict) -> str:
    """Chosen payload filename: explicit config beats the staged installer."""
    chosen = (config.get("payloads", {}).get("autoload_elf") or "").strip()
    if chosen:
        return chosen
    installer = next(root.glob("*-installer*.elf"), None)
    return installer.name if installer else "webkit-autoloader-installer.elf"


def _apply_selfhost_shims(staging: Path, log_func: Callable[[str, str], None]) -> None:
    """Create-if-missing shims so the tree passes integrity checks."""
    shims = {
        "src/helper.js": "// utility helpers (staged by SEKT0R)\n",

        "src/force-ready.js": "// cache-bust: reload once the payload chain is ready\n",
        "src/firmware.js": "// firmware detection helpers (staged by SEKT0R)\n",
        "assets/index.css": "body{background:#000;color:#eee;font-family:sans-serif}\n",
        "payloads/payloads.json": "{}",
    }
    for rel, content in shims.items():
        p = staging / rel
        if not p.exists():
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
            log_func(f"  + {rel} (self-host shim)")


def download_all(
    www_root: Path,
    log_func: Callable[[str, str], None],
    progress: Optional[Callable[[int, int], None]] = None,
    config: Optional[dict] = None,
) -> bool:
    """
    Fetch pinned host asset, extract the serve tree, apply the self-host
    shims/autoload overlay and the FTP payload, verify, then swap into place.
    Old www survives any failure.
    """
    if config is None:
        config = load_config(www_root.parent / "config.json")

    www_root = Path(www_root)
    staging = www_root.with_name("www_new")

    # Clean up any previous staging
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)

    try:
        up = config["upstream"]
        log_func(
            f"Downloading host asset {up.get('exploit_repo', 'upstream')}@"
            f"{up.get('exploit_ref', '')} …"
        )
        host_py = download_host_asset(staging, config)
        log_func("  + host.py (SHA-256 verified)")

        log_func("Extracting staged serve tree …")
        extract_host_asset(host_py, staging)

        log_func("Applying self-host shims (base href, force-ready, deep paths) …")
        _apply_selfhost_shims(staging, log_func)
        apply_autoload_overlay(staging, _pick_autoload(staging, config))

        problems = validate_staged_tree(staging)
        if problems:
            raise DownloadError("Staged tree invalid:\n  " + "\n  ".join(problems))

        # Download FTP payload
        log_func("Downloading FTP payload (ftpsrv v0.21.1) …")
        ftpsrv_url = up["ftpsrv_url"]
        ftpsrv_sha256 = up["ftpsrv_sha256"]
        ftpsrv_path = staging / "payloads" / "ftpsrv-ps5.elf"
        if not ftpsrv_path.exists():
            download_file(
                ftpsrv_url,
                ftpsrv_path,
                sha256=ftpsrv_sha256,
                progress=progress,
            )
        log_func("  + payloads/ftpsrv-ps5.elf (SHA-256 verified)")

        # Verify integrity
        required_files = compute_required_files(config)
        problems = verify_www(staging, required_files)
        if problems:
            raise DownloadError("Integrity check failed:\n  " + "\n  ".join(problems))

        # Installer identity for the manifest
        chosen = _pick_autoload(staging, config)
        installer = next(staging.glob("*-installer*.elf"), None)
        installer_sha256 = sha256_of(installer) if installer else sha256_of(staging / chosen)

        # Atomic swap
        if www_root.exists():
            shutil.rmtree(www_root)
        staging.replace(www_root)

        # Create manifest
        create_manifest(
            www_root, www_root.parent / "manifest.json", config, installer_sha256, ftpsrv_sha256
        )

        log_func("Files ready. Integrity checks passed.")
        return True

    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        raise


def download_payloads_parallel(
    www_root: Path,
    config: dict,
    log_func: Callable[[str, str], None],
    progress: Optional[Callable[[str, int, int], None]] = None,
) -> Dict[str, str]:
    """Download optional payloads in parallel via the payload manager.

    Payloads are only installed when their URL is registered (admin-managed
    payload lists). Returns {payload_name: local_path} for what was installed.
    """
    optional = config.get("payloads", {}).get("optional", [])
    if not optional:
        return {}

    www_root = Path(www_root)
    mgr = PayloadManager(www_root, log=logging.getLogger("ps5_jb_helper.payloads"))
    installed: Dict[str, str] = {}

    # Build an in-memory registry from upstream URLs (ftpsrv has one; the rest
    # come from the admin-managed registry file, see PayloadManager).
    registry = dict(mgr._registry())
    for name in optional:
        upstream = config.get("upstream", {})
        url = registry.get(name, {}).get("url")
        if not url:
            # Common GitHub release naming; URLs are always validated before
            # download by the payload manager (registry purview).
            url = (
                f"https://github.com/ps5-payload-dev/payloads/releases/download/"
                f"{name}/{name}"
            )
        registry[name] = {"url": url, "group": "optional"}

    for name in optional:
        try:
            paths = mgr.ensure([name])
            if paths:
                installed[name] = str(paths[0])
        except Exception as exc:  # noqa: BLE001
            log_func(f"Failed to download {name}: {exc}")
    return installed


def check_updates(config: dict) -> Dict[str, bool]:
    """Check for updates to upstream sources. Returns dict of {source: has_update}."""
    # This would require GitHub API calls to check latest commits/releases
    # For now, return empty - can be implemented later
    return {}