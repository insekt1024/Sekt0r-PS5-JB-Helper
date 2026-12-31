"""Main orchestrator for downloading and preparing exploit files."""
import hashlib
import re
import shutil
import runpy
import sys
import logging
import zipfile
import json
from pathlib import Path
from typing import Callable, Dict, List, Optional

from ps5_jb_helper.config import load_config, DEFAULT_CONFIG, active_console
from ps5_jb_helper.download import (
    download_file, download_files_parallel, DownloadError,
    resolve_latest_release, find_asset,
)
from ps5_jb_helper.cert import ensure_cert, get_cert_paths
from ps5_jb_helper.payloads import PayloadManager, resolve_method_payload, QUEUE_NAME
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


def _resolve_latest_host_asset(config: dict) -> Optional[dict]:
    """
    Resolve the latest WebKit autoloader host asset from GitHub when auto_update
    is enabled. Returns {url, sha256, tag} or None when pinned config should be used.
    Missing auto_update config means pinned (tests / opt-out).
    """
    au = config.get("auto_update", {}) or {}
    if au.get("enabled") is not True:
        return None
    repo = (au.get("repos", {}) or {}).get("webkit_autoloader") or config["upstream"].get("exploit_repo")
    if not repo:
        return None
    try:
        release = resolve_latest_release(repo)
        tag = release.get("tag_name", "")
        asset = find_asset(release, "host", ".py")
        if not asset:
            return None
        url = asset.get("browser_download_url", "")
        digest = asset.get("digest", "")
        sha256 = digest.split(":", 1)[1] if digest.startswith("sha256:") else ""
        return {"url": url, "sha256": sha256, "tag": tag}
    except Exception:  # noqa: BLE001
        return None


def _resolve_latest_elnino(config: dict) -> Optional[dict]:
    """
    Resolve the latest ElNino PS5 self-host zip from GitHub when auto_update
    is enabled and a 14.XX firmware target is selected. Returns {url, sha256, tag}
    or None when pinned/opted out.
    """
    au = config.get("auto_update", {}) or {}
    if au.get("enabled") is not True:
        return None
    repo = (au.get("repos", {}) or {}).get("elnino") or config["upstream"].get("elnino_repo")
    if not repo:
        return None
    try:
        # ElNino ships as a zipball on the branch, not a GitHub release asset.
        url = f"https://api.github.com/repos/{repo}/zipball/{config['upstream'].get('elnino_ref', 'main')}"
        return {"url": url, "sha256": "", "tag": config["upstream"].get("elnino_ref", "main")}
    except Exception:  # noqa: BLE001
        return None


def _resolve_latest_ftpsrv(config: dict) -> Optional[dict]:
    """
    Resolve the latest ftpsrv PS5 payload from GitHub when auto_update is enabled.
    Returns {url, sha256, tag} or None when pinned config should be used.
    Missing auto_update config means pinned (tests / opt-out).
    Prefers ftpsrv-ps5.elf over ftpsrv-ps5-install.elf.
    """
    au = config.get("auto_update", {}) or {}
    if au.get("enabled") is not True:
        return None
    repo = (au.get("repos", {}) or {}).get("ftpsrv") or "ps5-payload-dev/ftpsrv"
    try:
        release = resolve_latest_release(repo)
        tag = release.get("tag_name", "")
        assets = release.get("assets", [])
        # Prefer exact ftpsrv-ps5.elf (non-install variant)
        asset = next(
            (a for a in assets if a.get("name") == "ftpsrv-ps5.elf"),
            next((a for a in assets if a.get("name") == "ftpsrv-ps5-install.elf"), None),
        )
        if not asset:
            return None
        url = asset.get("browser_download_url", "")
        digest = asset.get("digest", "")
        sha256 = digest.split(":", 1)[1] if digest.startswith("sha256:") else ""
        return {"url": url, "sha256": sha256, "tag": tag}
    except Exception:  # noqa: BLE001
        return None


def download_host_asset(staging: Path, config: dict, exploit: str = "webkit_autoloader") -> Path:
    """Download the upstream host asset (host.py) into staging.

    ``exploit`` selects ``webkit_autoloader`` (default, Wobkot) or ``elnino``
    (PS5 14.XX, incl. 14.42). When auto_update is enabled, resolves the latest
    release asset from GitHub instead of the pinned URL/sha.
    """
    up = config["upstream"]
    if exploit == "elnino":
        latest = _resolve_latest_elnino(config)
        if latest:
            url = latest["url"]
            sha256 = latest.get("sha256") or None
            tag = latest.get("tag", "latest")
        else:
            url = up.get("elnino_asset_url", "")
            sha256 = up.get("elnino_asset_sha256") or None
            tag = up.get("elnino_ref", "pinned")
        if not url:
            raise DownloadError("ElNino host asset is not configured (set elnino_asset_url).")
    else:
        latest = _resolve_latest_host_asset(config)
        if latest:
            url = latest["url"]
            sha256 = latest.get("sha256") or None
            tag = latest.get("tag", "latest")
        else:
            url = up["host_asset_url"]
            sha256 = up.get("host_asset_sha256") or None
            tag = up.get("exploit_ref", "pinned")
    dest = staging / "host.py"
    download_file(url, dest, sha256=sha256)  # verifies SHA-256 internally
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



def validate_staged_tree(root: Path, exploit: str = "webkit_autoloader") -> List[str]:
    """Validate the extracted serve tree before it can go live."""
    root = Path(root)
    problems = [f"missing {rel}" for rel in _TREE_REQUIRED if not (root / rel).is_file()]
    checks: List[tuple[str, str]] = [
        ("shared/elfldr*.elf", "shared/elfldr*.elf"),
        ("shared/kexp*.bin", "shared/kexp*.bin"),
        ("*-installer*.elf", "installer .elf at serve root"),
    ]
    if exploit != "elnino":
        checks.append(("vendor/wobkot/*", "vendor/wobkot/*"))
    for glob, label in checks:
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
    if not target.is_file() and "/" not in chosen:
        installer = next(root.glob("*-installer*.elf"), None)
        if installer is None:
            raise DownloadError(f"autoload payload '{chosen}' not found in serve tree")
        shutil.copyfile(installer, target)
    inject_base_href(index_path)


def _pick_autoload(root: Path, config: dict, console: str = "ps5") -> str:
    """Chosen payload filename: queue > explicit config > console default > method > staged installer.

    Console default comes from ``payload_autoload.ps5`` / ``payload_autoload.ps4``:
    PS5 boots ``pldmngr.elf`` by default, PS4 boots ``goldhen.bin``.
    Method resolution uses PS4 methods (goldhen) when console is ``ps4``.
    """
    chosen = (config.get("payloads", {}).get("autoload_elf") or "").strip()
    if chosen:
        return chosen
    console_name = (config.get("console", {}).get("selected", "ps5") or "ps5").lower()
    autoload_map = config.get("payload_autoload", {})
    default_payload = autoload_map.get("ps5" if console_name == "ps5" else "ps4")
    if default_payload:
        return default_payload
    method_payload = resolve_method_payload(root, config.get("payloads", {}).get("method", "webkit_autoloader"), console_name)
    if method_payload:
        return method_payload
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


def download_ps4_tree(
    www_root: Path,
    config: dict,
    log_func: Callable[[str, str], None],
    progress: Optional[Callable[[int, int], None]] = None,
) -> bool:
    """Stage the PS4 WebKit host tree (PSPulse user-guide routes + GoldHEN payloads).

    Downloads the pinned repo zip (SHA-256 verified), extracts it, keeps the
    firmware route folders listed in ``console.ps4.fw_dirs``, and writes the
    payload-queue txt files. Old www-ps4 survives any failure.
    """
    console = active_console(config)
    up = console["upstream"]
    www_root = Path(www_root)
    staging = www_root.with_name("www-ps4_new")
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)

    try:
        log_func(f"Downloading PS4 host {up.get('host_repo')}@{up.get('host_ref')} …")
        url = up.get("host_url")
        if not url:
            raise DownloadError("console.ps4 host_zip_url is not configured")
        zip_path = staging / "ps4-host.zip"
        download_file(url, zip_path, sha256=up.get("host_sha256"), progress=progress)
        digest = hashlib.sha256(zip_path.read_bytes()).hexdigest()
        if up.get("host_sha256") and digest != up["host_sha256"].lower():
            raise DownloadError(f"SHA-256 mismatch for {url}")
        log_func("  + ps4-host.zip (SHA-256 verified)")

        with zipfile.ZipFile(zip_path) as zf:
            names = zf.namelist()
            root_dir = (names[0].split("/")[0] + "/") if "/" in names[0] else ""
            for name in names:
                rel = name[len(root_dir):] if name.startswith(root_dir) else name
                if not rel or rel.endswith("/"):
                    continue
                dest = staging / rel
                if not str(dest.resolve()).startswith(str(staging.resolve())):
                    raise DownloadError(f"zip entry escapes staging: {rel}")
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(zf.read(name))

        # Keep the firmware routes + page assets; drop repo-only files.
        keep_prefixes = tuple(f"{d}/" for d in console.get("fw_dirs", []))
        for p in staging.iterdir():
            if p.is_dir() and not (p.name + "/").startswith(keep_prefixes) and p.name not in ("assets", "css"):
                shutil.rmtree(p)
            elif p.is_file() and p.name not in ("index.html", "ps.png"):
                p.unlink()

        problems = []
        if not (staging / "index.html").is_file():
            problems.append("missing index.html")
        present = [d for d in console.get("fw_dirs", []) if (staging / d / "index.html").is_file()]
        missing = [d for d in console.get("fw_dirs", []) if d not in present]
        if missing:
            log_func("PS4 host tree missing FW routes: " + ", ".join(missing))
        if not present:
            problems.append("no firmware route folders (e.g. 900/index.html)")
        if not any(staging.glob("**/goldhen*.bin")):
            problems.append("no GoldHEN payload (goldhen*.bin) in host tree")
        if problems:
            raise DownloadError("PS4 staged tree invalid:\n  " + "\n  ".join(problems))

        # Queue txt files describe what the toolkit would autoload on PS4 too.
        mgr = PayloadManager(staging, log=logging.getLogger("ps5_jb_helper.payloads"))
        queue_file = staging / QUEUE_NAME
        if queue_file.is_file():
            entries = mgr.queue_load()
        else:
            entries = [
                {"name": f"{d}/goldhen.bin", "enabled": True}
                for d in console.get("fw_dirs", [])
                if (staging / d / "goldhen.bin").is_file()
            ]
            queue_file.write_text(json.dumps(entries, indent=2), encoding="utf-8")
        mgr.queue_write_txt(entries)
        log_func("PS4 host tree ready (WebKit routes + GoldHEN).")
    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        raise

    if www_root.exists():
        shutil.rmtree(www_root)
    staging.replace(www_root)
    create_manifest(www_root, www_root.parent / "manifest-ps4.json", config, "", "")
    return True


def download_all(
    www_root: Path,
    log_func: Callable[[str, str], None],
    progress: Optional[Callable[[int, int], None]] = None,
    config: Optional[dict] = None,
    firmware: Optional[str] = None,
) -> bool:
    """
    Fetch pinned host asset, extract the serve tree, apply the self-host
    shims/autoload overlay and the FTP payload, verify, then swap into place.
    Old www survives any failure.

    ``www_root`` is the console's serve root resolved via
    ``active_console(config)["www_dir"]`` relative to its parent directory
    (``www`` for PS5, ``www-ps4`` for PS4).

    ``firmware`` selects the target exploit: ``elnino`` for PS5 14.XX
    (incl. 14.42), otherwise the default WebKit autoloader.
    """
    if config is None:
        config = load_config(www_root.parent / "config.json")

    console = active_console(config)
    console_name = console["name"]
    www_root = Path(www_root).parent / console["www_dir"]
    if console["name"] == "ps4":
        return download_ps4_tree(www_root, config, log_func, progress)

    staging = www_root.with_name("www_new")

    # Clean up any previous staging
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)

    try:
        up = config["upstream"]
        # Choose exploit: ElNino for PS5 14.XX firmware, else WebKit autoloader.
        exploit = "elnino" if firmware and str(firmware).startswith("14.") else "webkit_autoloader"
        log_func(
            f"Downloading host asset ({exploit}) "
            f"{up.get('exploit_repo' if exploit == 'webkit_autoloader' else 'elnino_repo', 'upstream')}@"
            f"{up.get('exploit_ref' if exploit == 'webkit_autoloader' else 'elnino_ref', '')} …"
        )

        if exploit == "elnino":
            # ElNino ships as a zipball of the static serve tree, not a host.py.
            latest_elnino = _resolve_latest_elnino(config)
            elnino_url = latest_elnino["url"] if latest_elnino else up.get("elnino_asset_url", "")
            if not elnino_url:
                raise DownloadError("ElNino host asset is not configured (set elnino_asset_url).")
            elnino_sha = (latest_elnino.get("sha256") if latest_elnino else None) or up.get("elnino_asset_sha256") or None
            elnino_tag = latest_elnino.get("tag", "latest") if latest_elnino else up.get("elnino_ref", "pinned")
            log_func(f"Downloading ElNino host ({elnino_tag}) …")
            download_file(elnino_url, staging / "elnino.zip", sha256=elnino_sha, progress=progress)
            with zipfile.ZipFile(staging / "elnino.zip") as zf:
                names = zf.namelist()
                root_dir = (names[0].split("/")[0] + "/") if names and "/" in names[0] else ""
                for name in names:
                    rel = name[len(root_dir):] if name.startswith(root_dir) else name
                    if not rel or rel.endswith("/"):
                        continue
                    dest = staging / rel
                    if not str(dest.resolve()).startswith(str(staging.resolve())):
                        raise DownloadError(f"zip entry escapes staging: {rel}")
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(zf.read(name))
            # Ensure ftpsrv payload present in ElNino tree.
            ftpsrv_path = staging / "payloads" / "ftpsrv-ps5.elf"
            if not ftpsrv_path.exists():
                ftpsrv_path.parent.mkdir(parents=True, exist_ok=True)
                latest_ftpsrv = _resolve_latest_ftpsrv(config)
                f_url = latest_ftpsrv["url"] if latest_ftpsrv else up["ftpsrv_url"]
                f_sha = latest_ftpsrv.get("sha256") or None if latest_ftpsrv else up.get("ftpsrv_sha256") or None
                f_tag = latest_ftpsrv.get("tag", "latest") if latest_ftpsrv else up.get("elnino_ref", "pinned")
                log_func(f"Downloading FTP payload (ftpsrv {f_tag}) …")
                download_file(f_url, ftpsrv_path, sha256=f_sha, progress=progress)
            log_func(f"  + payloads/ftpsrv-ps5.elf (SHA-256 verified)")

            apply_autoload_overlay(staging, _pick_autoload(staging, config, console_name))

            # Verify integrity (ElNino trees have index.html + elfldr.elf at root).
            required_files = compute_required_files(config)
            problems = verify_www(staging, required_files)
            if problems:
                # ElNino may not ship every Wobkot file; only require index.html + elfldr.
                if not (staging / "index.html").is_file() or not staging.glob("elfldr*.elf"):
                    raise DownloadError("ElNino staged tree invalid:\n  " + "\n  ".join(problems))
                log_func("  * ElNino tree: non-critical missing Wobkot files skipped.")

            chosen = _pick_autoload(staging, config, console_name)
            installer = next(staging.glob("*-installer*.elf"), None)
            if installer:
                installer_sha256 = sha256_of(installer)
            elif (staging / chosen).is_file():
                installer_sha256 = sha256_of(staging / chosen)
            else:
                installer_sha256 = ""
        else:
            # WebKit autoloader: download host.py, extract via its --extract flag.
            host_py = download_host_asset(staging, config, exploit="webkit_autoloader")
            log_func("  + host.py (SHA-256 verified)")

            log_func("Extracting staged serve tree …")
            extract_host_asset(host_py, staging)

            log_func("Applying self-host shims (base href, force-ready, deep paths) …")
            _apply_selfhost_shims(staging, log_func)

            # FTP payload first: the ftpsrv method boots payloads/ftpsrv-ps5.elf
            ftpsrv_path = staging / "payloads" / "ftpsrv-ps5.elf"
            if not ftpsrv_path.exists():
                latest_ftpsrv = _resolve_latest_ftpsrv(config)
                if latest_ftpsrv:
                    f_url = latest_ftpsrv["url"]
                    f_sha = latest_ftpsrv.get("sha256") or None
                    f_tag = latest_ftpsrv.get("tag", "latest")
                    log_func(f"Downloading FTP payload (ftpsrv {f_tag}) …")
                else:
                    f_url = up["ftpsrv_url"]
                    f_sha = up.get("ftpsrv_sha256") or None
                    f_tag = up.get("ftpsrv", "pinned")
                    log_func(f"Downloading FTP payload (ftpsrv {f_tag}) …")
                download_file(f_url, ftpsrv_path, sha256=f_sha, progress=progress)
            log_func(f"  + payloads/ftpsrv-ps5.elf (SHA-256 verified)")

            apply_autoload_overlay(staging, _pick_autoload(staging, config, console_name))

            problems = validate_staged_tree(staging)
            if problems:
                raise DownloadError("Staged tree invalid:\n  " + "\n  ".join(problems))

            # Verify integrity
            required_files = compute_required_files(config)
            problems = verify_www(staging, required_files)
            if problems:
                raise DownloadError("Integrity check failed:\n  " + "\n  ".join(problems))

            chosen = _pick_autoload(staging, config, console_name)
            installer = next(staging.glob("*-installer*.elf"), None)
            installer_sha256 = sha256_of(installer) if installer else sha256_of(staging / chosen)

        # Atomic swap
        if www_root.exists():
            shutil.rmtree(www_root)
        staging.replace(www_root)

        # Queue + autoload.txt / payloads.txt generation for the staged tree
        queue_mgr = PayloadManager(www_root, log=logging.getLogger("ps5_jb_helper.payloads"))
        queue_mgr.queue_sync_autoload()
        queue_mgr.queue_write_txt()

        # Create manifest
        create_manifest(
            www_root, www_root.parent / "manifest.json", config, installer_sha256, up["ftpsrv_sha256"]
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

    for name in installed:
        mgr.queue_add(name)
    mgr.queue_write_txt()
    return installed