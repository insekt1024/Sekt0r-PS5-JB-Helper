## v2.3.0 — Auto-fetch latest WebKit & payloads

- **Auto-update at runtime**: `download_all` now resolves the latest WebKit autoloader `host.py` and `ftpsrv-ps5.elf` from GitHub releases instead of only pinned URLs/sha256s (controlled by `auto_update.enabled`, on by default)
- New `check_for_updates()` in download module queries GitHub `repos/{repo}/releases/latest` and reports pinned vs latest per repo
- GUI: "Check for updates" button + i18n keys (en/fa): `check_updates`, `updates_found`, `updates_none`, `update_check_fail`
- `resolve_latest_release`, `find_asset`, `resolve_latest_payload_url` helpers for resolving any GitHub release asset
- Pinned fallbacks still used when auto_update is disabled or GitHub is unreachable
- Version bumped to 2.3.0 across all manifests

Built as onefile Windows EXE via Nuitka. Self-host WebKit autoloader with local DNS + HTTP/HTTPS servers.

MIT License - Security Research Only
