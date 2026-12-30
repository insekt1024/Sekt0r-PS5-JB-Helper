"""Download module for PS5 Jailbreak Helper."""
import hashlib
import json
import os
import shutil
import threading
import urllib.error
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple, Union
import time
import random

from ps5_jb_helper.config import CFG


# User agent for downloads
USER_AGENT = "ps5-jb-helper/2.0.0"

# GitHub API base
GITHUB_API = "https://api.github.com"

DEFAULT_TIMEOUT = 30
DEFAULT_CHUNK_SIZE = 65536
DEFAULT_MAX_RETRIES = 3
DEFAULT_RETRY_DELAY = 2
GITHUB_API_TIMEOUT = 15


class DownloadError(Exception):
    """Download-related errors."""
    pass


def http_get(url: str, timeout: int = DEFAULT_TIMEOUT) -> urllib.request.urlopen:
    """Perform HTTP GET request with custom user agent."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    return urllib.request.urlopen(req, timeout=timeout)


def download_file(
    url: str,
    dest: Union[str, Path],
    progress: Optional[Callable[[int, int], None]] = None,
    sha256: Optional[str] = None,
    timeout: Optional[int] = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    max_retries: int = DEFAULT_MAX_RETRIES,
    retry_delay: float = DEFAULT_RETRY_DELAY,
) -> str:
    """
    Download a file with retries, progress callback, and optional SHA-256 verification.
    Returns the SHA-256 hash of the downloaded file.

    When *timeout* is not given it is read from config ``download.timeout``
    (falling back to ``DEFAULT_TIMEOUT``), so operators can tune the hang window
    without editing code.
    """
    if timeout is None:
        timeout = int((CFG.get("download") or {}).get("timeout", DEFAULT_TIMEOUT) or DEFAULT_TIMEOUT)
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    # Unique temp name so parallel downloads to the same dir (same basename)
    # never clobber each other's .part file.
    tmp = dest.with_name(f"{dest.name}.part-{os.getpid()}-{threading.get_ident()}")

    last_error = None

    for attempt in range(1, max_retries + 1):
        try:
            h = hashlib.sha256()
            with http_get(url, timeout=timeout) as r, open(tmp, "wb") as f:
                total = int(r.headers.get("Content-Length") or 0)
                done = 0
                while True:
                    chunk = r.read(chunk_size)
                    if not chunk:
                        break
                    f.write(chunk)
                    h.update(chunk)
                    done += len(chunk)
                    if progress:
                        progress(done, total)

            # Verify SHA-256 if provided
            if sha256 and h.hexdigest().lower() != sha256.lower():
                tmp.unlink(missing_ok=True)
                raise DownloadError(
                    f"SHA-256 mismatch for {url}\n expected {sha256}\n got      {h.hexdigest()}"
                )

            # Atomic replace
            tmp.replace(dest)
            return h.hexdigest()

        except Exception as e:
            last_error = e
            tmp.unlink(missing_ok=True)

            if attempt < max_retries:
                # Exponential backoff with jitter
                delay = retry_delay * attempt + random.uniform(0, 0.5)
                time.sleep(delay)
            else:
                raise DownloadError(f"Download failed after {max_retries} attempts: {last_error}") from last_error

    raise DownloadError(f"Download failed: {last_error}")  # Should not reach here


def download_files_parallel(
    urls: Dict[str, str],
    dest_dir: Path,
    progress: Optional[Callable[[str, int, int], None]] = None,
    sha256_map: Optional[Dict[str, str]] = None,
    max_workers: int = 4,
    **download_kwargs,
) -> Dict[str, str]:
    """
    Download multiple files in parallel.
    urls: {relative_path: url}
    Returns {relative_path: sha256}
    """
    results = {}
    errors = {}

    def download_one(rel_path: str, url: str) -> tuple[str, str]:
        dest = dest_dir / rel_path
        sha = download_file(
            url,
            dest,
            progress=lambda d, t: progress(rel_path, d, t) if progress else None,
            sha256=sha256_map.get(rel_path) if sha256_map else None,
            **download_kwargs,
        )
        return rel_path, sha

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_path = {
            executor.submit(download_one, rel, url): rel
            for rel, url in urls.items()
        }

        for future in as_completed(future_to_path):
            rel = future_to_path[future]
            try:
                rel_path, sha = future.result()
                results[rel_path] = sha
            except Exception as e:
                errors[rel] = str(e)

    if errors:
        raise DownloadError(f"Failed downloads: {errors}")

    return results


def download_and_extract_zip(
    zip_url: str,
    dest_dir: Path,
    progress: Optional[Callable[[int, int], None]] = None,
    **download_kwargs,
) -> Path:
    """Download a ZIP file and extract it. Returns the extracted root directory."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    zip_path = dest_dir / "download.zip"

    download_file(zip_url, zip_path, progress=progress, **download_kwargs)

    with zipfile.ZipFile(zip_path) as z:
        z.extractall(dest_dir / "unzip")

    zip_path.unlink()

    # Find the root directory (should contain index.html)
    roots = [p for p in (dest_dir / "unzip").iterdir() if p.is_dir() and (p / "index.html").is_file()]
    if len(roots) != 1:
        shutil.rmtree(dest_dir / "unzip", ignore_errors=True)
        raise DownloadError("Unexpected archive layout: no single index.html root")

    return roots[0]


def verify_sha256(file_path: Path, expected: str) -> bool:
    """Verify file SHA-256 hash."""
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower() == expected.lower()


# --------------------------------------------------------------------------- #
# GitHub latest-release resolver (auto-fetch latest versions at runtime)
# --------------------------------------------------------------------------- #
def _gh_request(url: str, timeout: int = GITHUB_API_TIMEOUT) -> dict:
    """Make a GitHub API GET request and return parsed JSON."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def resolve_latest_release(repo: str, tag: Optional[str] = None) -> dict:
    """
    Resolve a GitHub release. If *tag* is given, fetch that specific tag;
    otherwise fetch the latest release (excluding pre-releases unless all are pre).

    Returns the release JSON dict with tag_name, assets, etc.
    Raises DownloadError on failure.
    """
    endpoint = f"/repos/{repo}/releases/tags/{tag}" if tag else f"/repos/{repo}/releases/latest"
    try:
        return _gh_request(GITHUB_API + endpoint)
    except Exception as e:
        raise DownloadError(f"GitHub release lookup failed for {repo}: {e}") from e


def find_asset(release: dict, name_contains: str, name_endswith: Optional[str] = None) -> Optional[dict]:
    """
    Find an asset in a release whose name contains *name_contains* (and optionally
    ends with *name_endswith*). Returns the asset dict or None.
    """
    for a in release.get("assets", []):
        name = a.get("name", "")
        if name_contains in name and (name_endswith is None or name.endswith(name_endswith)):
            return a
    return None


def resolve_latest_payload_url(repo: str, asset_name: str, tag: Optional[str] = None) -> Tuple[str, str, str]:
    """
    Resolve the download URL + SHA-256 for a payload asset from GitHub.

    Returns (tag_name, download_url, sha256_hex).
    The sha256 comes from the asset digest (sha256:...) when available.
    """
    release = resolve_latest_release(repo, tag)
    tag_name = release.get("tag_name", "unknown")
    asset = find_asset(release, asset_name)
    if not asset:
        raise DownloadError(f"Asset '{asset_name}' not found in {repo} release {tag_name}")
    url = asset.get("browser_download_url", "")
    digest = asset.get("digest", "")
    sha256 = ""
    if digest.startswith("sha256:"):
        sha256 = digest.split(":", 1)[1]
    return tag_name, url, sha256


def check_for_updates(config: dict) -> dict:
    """
    Check configured repos for newer releases than the pinned refs.

    Returns a dict of {repo: {"pinned": ..., "latest": ..., "update_available": bool}}.
    Non-fatal: failures per-repo are recorded as errors, not raised.
    """
    results: Dict[str, dict] = {}

    def check(repo_key: str, repo: str, pinned: str) -> None:
        try:
            release = resolve_latest_release(repo)
            latest = release.get("tag_name", "")
            results[repo_key] = {
                "pinned": pinned,
                "latest": latest,
                "update_available": latest != pinned,
            }
        except Exception as e:  # noqa: BLE001
            results[repo_key] = {"pinned": pinned, "latest": "", "error": str(e)}

    up = config.get("upstream", {})
    check("webkit_autoloader", up.get("exploit_repo", ""), up.get("exploit_ref", ""))

    p4 = config.get("console", {}).get("ps4", {})
    if p4.get("host_repo"):
        check("ps4_host", p4["host_repo"], p4.get("host_ref", ""))

    elnino = config.get("upstream", {}).get("elnino_repo")
    if elnino:
        check("elnino", elnino, config.get("upstream", {}).get("elnino_ref", "main"))

    return results