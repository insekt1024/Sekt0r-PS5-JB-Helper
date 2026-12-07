# Upstream map — itsPLK/ps5-webkit-autoloader v0.8.4

Pinned source of truth for the Wobkot-based WebKit autoloader. Verified 2026-12-06.

## Pins

| Item | Value |
|---|---|
| Upstream repo | `itsPLK/ps5-webkit-autoloader` (Wobkot/ufm42 core, no separate Relapse/RCM page) |
| Tag | `v0.8.4` (released 2026-11-23; Wobkot core `452046e`) |
| FW range | 3.00 – 13.60 |
| Host asset | `https://github.com/itsPLK/ps5-webkit-autoloader/releases/download/v0.8.4/webkit-autoloader-host_v0.8.4.py` |
| Host asset sha256 | `753f01f0092542078d8285d80b0c70fdf8b11d80ec6e982358d146e16bb5b108` (37,697 lines, stdlib-only) |
| Installer ELF | `webkit-autoloader-installer_v0.8.4.elf` (1,885,440 B) — inside host asset zip |
| Legacy fallback (config only) | WAK1360-Relapse repo @ `b2398fd5bea116f990595e0a187ae94d8c6db43d`, FW 7.00–13.60 |

Host CLI: `--ip --target --dns-port --https-port --http-port --strict-host --no-dns --no-https --verbose --cert --key --extract --no-color`.
`--extract <dir>` writes the complete serve tree (this is the build primitive our orchestrator wraps).

## Serve tree (from `host.py --extract`)

```
index.html                 # mod loader page; STANDALONE.payloads[0] at ~line 31
app.js / src/ / vendor/wobkot/   # Wobkot page + userland
offsets/<fw>.js            # 37 files: 3.00, 3.10, 3.20, 4.00, 4.02, 4.03, 4.50, 4.51,
                           # 7.00…13.60 incl 8.x, 9.00/9.05/9.20/9.40/9.60, 10.x,
                           # 11.00/11.20/11.40/11.60, 12.00/12.02/12.20/12.40/12.60/12.70,
                           # 13.00/13.20/13.40/13.42/13.60
payloads/autoloader.js     # NR socket layer + payload streamer
payloads/relapse.js payloads/poops.js
shared/elfldr-ps5-v0.27-b57d0e9.elf
shared/kexp-v0.8-24cf6e5.bin
webkit-autoloader-installer_v0.8.4.elf   # autoload payload root
```

Page uses AppCache so binaries pre-cache to the console and survive OOM.

## Auto payload loading (console-side flow)

1. `index.html` `STANDALONE.payloads[0]`:
   `{ name: "autoloader.js", url: "payloads/autoloader.js", args: ["webkit-autoloader-installer_v0.8.4.elf"] }`
2. `payloads/autoloader.js` reads `api.args[0]` as the ELF name and fetches it relative (pre-exploit).
3. NetRibs consts: `SOCKET:0x61`, `CONNECT:0x62`, `CLOSE:6`, `GETUID:24`;
   `isElfldrRunning` probes 127.0.0.1:9021; exploit selected from UA
   `/PlayStation 5\/(\d+\.\d+)/`.
4. Payload streams to elfldr on 9021 — no page click needed once the arg points at a file.

Our overlay = rewrite the single `args[0]` string in staging `index.html` (TASK-16) and serve the payload at the site root (TASK-19).

## FW → exploit selection (upstream policy)

- FW < 7.00 or FW > 12.00 → Relapse.
- FW 7.00 – 12.00:
  - online (internet available) → Relapse;
  - offline → Poops.
- 3.00/3.10/3.20 added in v0.8.4 (Wobkot 452046e).

## Host request-path quirk (relevant to classifier)

`host.py` `_relative_path()` rewrites any URL containing `/document/` (e.g. the
PS5 user-guide deep paths `/document/en/ps5/X`) to the repo-root path `X` so
guide-triggered runs hit the entry page. Our classifier (TASK-22) adds UA +
`offsets/<fw>.js` detection.

## Sources

- GitHub release API `repos/itsPLK/ps5-webkit-autoloader/releases/tags/v0.8.4` (assets: host.exe 10,732,434 B, host.py 3,091,453 B, installer.elf 1,885,440 B)
- upstream `CHANGELOG.md`
- extracted tree from `--extract` of the SHA-verified host.py