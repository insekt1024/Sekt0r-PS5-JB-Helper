# SEKT0R Auto Jailbreak Tool v2.4.1

Release date: 2027-01-01

Maintenance release — ElNino 14.xx correctness and docs.

## What changed
- Firmware matrix corrected to the real ElNino 14.xx line (14.00, 14.10, 14.20, 14.22, 14.23, 14.40, 14.42); non-existent 14.01/14.30 removed; max_version 14.99 -> 14.42; ElNino exploit_map clamped to 14.00-14.42.
- README updated: ElNino 14.00-14.42 support documented (was "14.00+ impossible"); unsupported-banner note to "above 14.42".
- Version bumped to 2.4.1 across package, config defaults, GUI and dependency-updater User-Agent.

## Verification
- Targeted pytest subset (firmware matrix, config validation/roundtrip, orchestrator ElNino 14.42 flow): 14 passed, exit 0.
- Pre-existing environment-dependent failures (http_webkit, dns_*) unchanged vs unedited baseline; GUI Qt tests excluded (headless hang, identical on baseline).

Security research tooling for consoles you own. Firmware 14.00-14.42 uses the ElNino WebKit chain (see docs/elnino-14xx-jailbreak.md). PS5 cannot be downgraded.
