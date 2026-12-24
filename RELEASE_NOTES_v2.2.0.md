## v2.2.0

- **PS4 GoldHEN (Wobkot) method**: GoldHEN added to the UI method dropdown for PS4 consoles
- Method dropdown now switches between PS5 (WebKit autoloader, ELF loader, FTP server) and PS4 (GoldHEN) based on selected console
- `resolve_method_payload` takes a console arg for PS5/PS4 method selection
- Version bumped to 2.2.0 across all manifests

Built as onefile Windows EXE via Nuitka. Self-host WebKit autoloader with local DNS + HTTP/HTTPS servers.

MIT License - Security Research Only
