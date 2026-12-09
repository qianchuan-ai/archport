# Changelog

All notable changes to this project are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] — 2026-12-10

First public release.

### Added

- Auto-discovery of local HTTP services by walking the process table (`netstat` + `Win32_Process`), including IPv6-only listeners that `netstat -p TCP` misses.
- Project name resolution in four passes: process command line → project manifests (`package.json`, `pyproject.toml`, `.env`, `README`) → browser bookmarks and history → page title.
- Project-root detection: walks up to four levels looking for `.git`, `package.json`, `index.html` and similar markers, so `D:\Programs\my-app` resolves to `my-app`, not `Programs`.
- Dual output: HTML for browsers, plain text for scripts and AI agents, switched by User-Agent.
- Same-port, multiple-products support: each deep-linked page gets its own row instead of being folded into `+N`.
- Pin/unpin services, rename them, bind a port to a directory, and start a stopped service from the UI.
- Service archive that survives restarts, so stopped services still show their name, path, and start command.
- Startup logs per port at `/api/log/<port>`.
- **Command-line redaction**: `--token`, `--password`, `--api-key`, `--secret`, `--auth`, and `Bearer` values are replaced with `***` in all output.
- Zero configuration. Roots are auto-detected from the home directory and common code folders; override with `config.json` or `ARCHPORT_ROOTS`.
- `--port` flag and `ARCHPORT_PORT` environment variable.
- `start.bat` that opens the browser if the service is already running instead of spawning a duplicate.

### Fixed

- Startup crashed with `UnicodeEncodeError` on any console whose encoding is not UTF-8 (English Windows, CI runners). The banner contains Chinese text and `→`, and `print()` raised before the server started serving. Output is now encoded defensively, so the port opens on any codepage.
- Drive roots (`D:\`) were passed to `os.path.abspath()`, which resolves them against the current directory — every path under that drive failed to match.
- The interpreter path (`node.exe`, `python.exe`) sitting first on the command line stole the project name from the actual project path.
- Quoted paths containing spaces were truncated at the first space (`"C:\Program Files\..."` became `C:\Program`).
- Hidden directories (`.tools\...\22.23.4-6`) were reported as project names.
- `timeout /t` in `start.bat` exits with an error when there is no attached console.

[Unreleased]: https://github.com/qianchuan-ai/archport/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/qianchuan-ai/archport/releases/tag/v0.1.0
