"""Required-files regression: every integrity-checked path must exist in the real
pinned upstream tree (itsPLK/ps5-webkit-autoloader v0.8.4) or be an orchestrator
self-host shim. Recorded from an actual `host.py --extract` of the SHA-pinned
asset, so this fails if the config drifts from upstream reality."""
import copy
from pathlib import Path


from ps5_jb_helper.config import DEFAULT_CONFIG
from ps5_jb_helper.utils import compute_required_files

# Real files produced by host.py --extract at v0.8.4 (64 files, SHA-pinned).
UPSTREAM_TREE = {
    "app.js", "index.html", "style.css",
    *(f"offsets/{n}.js" for n in (
        "10.00", "10.01", "10.20", "10.40", "10.60", "11.00", "11.20",
        "11.40", "11.60", "12.00", "12.02", "12.20", "12.40", "12.60",
        "12.70", "13.00", "13.20", "13.40", "13.42", "13.60",
        "7.00", "7.01", "7.20", "7.40", "7.60", "7.61", "8.00", "8.20",
        "8.40", "8.60", "9.00", "9.05", "9.20", "9.40", "9.60")),
    "payloads/autoload.js", "payloads/autoloader.js", "payloads/poops.js",
    "payloads/relapse.js", "payloads/payloads.json",
    "shared/elfldr-ps5-v0.27-b57d0e9.elf", "shared/kexp-v0.8-24cf6e5.bin",
    "shared/README.md", "src/binaries.js", "src/inlinefetch.js",
    "src/kexp.js", "src/loader.js", "src/main.js", "src/net.js",
    "src/site.js", "src/standalone.js", "src/utils/int64.js",
    "src/utils/rop_slave.js", "src/wobkot_adapter.js", "src/wobkot_bootstrap.js",
    "vendor/wobkot/LICENSE.txt", "vendor/wobkot/src/kernel.js",
    "vendor/wobkot/src/misc.js", "vendor/wobkot/src/ps5/impl.js",
    "vendor/wobkot/src/ps5/relapse.js", "vendor/wobkot/src/userland.js",
    "webkit-autoloader-installer_v0.8.4.elf",
}

# Paths the orchestrator stages itself (self-host shims / overlay payload).
SHIM_PATHS = {
    "src/helper.js", "src/force-ready.js", "src/firmware.js",
    "assets/index.css", "payloads/ftpsrv-ps5.elf",
}


def test_required_files_resolve_against_real_tree():
    required = compute_required_files(copy.deepcopy(DEFAULT_CONFIG))
    unknown = [f for f in required if f not in UPSTREAM_TREE | SHIM_PATHS]
    assert unknown == [], f"required but not in v0.8.4 tree or shims: {unknown}"


def test_no_legacy_wak1360_paths():
    required = compute_required_files(copy.deepcopy(DEFAULT_CONFIG))
    assert "vendor/wobkot/wobkot.js" not in required
    payloads = [f for f in required if f.startswith("payloads/")]
    for legacy in ("OnionHEN.elf", "kstuff.elf", "shadowmountplus.elf"):
        assert legacy not in payloads


def test_shim_paths_are_not_upstream_files():
    # Guards the shim paths: if upstream ever ships real files there,
    # this list is stale and the shims must be revisited.
    assert SHIM_PATHS.isdisjoint(UPSTREAM_TREE)


def test_required_list_covers_core_tree():
    required = set(compute_required_files(copy.deepcopy(DEFAULT_CONFIG)))
    for core in ("index.html", "app.js", "offsets/13.60.js",
                 "payloads/payloads.json", "shared/elfldr-ps5-v0.27-b57d0e9.elf",
                 "shared/kexp-v0.8-24cf6e5.bin"):
        assert core in required
