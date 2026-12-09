# Archport

![Platform](https://img.shields.io/badge/platform-Windows-0078D6?style=flat-square)
![Python](https://img.shields.io/badge/python-3.8%2B-3776AB?style=flat-square)
![Dependencies](https://img.shields.io/badge/dependencies-none-22D3EE?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-3DA639?style=flat-square)
[![CI](https://github.com/qianchuan-ai/archport/actions/workflows/ci.yml/badge.svg)](https://github.com/qianchuan-ai/archport/actions/workflows/ci.yml)

**Twelve services running on your laptop. Reboot. Every bookmark is dead.**

Archport remembers what each port is.

[English](README.md) · [简体中文](README.zh-CN.md)

![Archport](docs/screenshot.png)

One Python file. No dependencies. Double-click and it runs.

Open `http://127.0.0.1:7777` and you get a list like this:

```
Running (12)

- my-blog · personal blog
  http://127.0.0.1:3000
  project: D:\Projects\my-blog

- dashboard
  http://127.0.0.1:8080
  project: D:\Projects\dashboard
```

Not just port numbers. It tells you which project is behind each port, where it lives, and how to bring it back.

## The problem

**You bookmark `localhost:5199` on Monday. On Tuesday it's a dead link.** You then have to remember which project that was, find the folder, and dig out the start command.

**You send `http://127.0.0.1:5975` to a colleague or an AI agent, and they see nothing.** Because HTTP is request-response: if the service isn't running, there is no response. No workaround exists at the protocol level.

Archport takes the other route: it keeps the port-to-project mapping **on disk**, so it can still tell you what a stopped service is, where it lives, and how to start it.

## Quick start

Python 3.8+ required.

**Windows: double-click `start.bat`.**

Or from a terminal:

```bash
python archport.py
```

Then open `http://127.0.0.1:7777`.

Different port:

```bash
python archport.py --port 8888
```

If it's already running, `start.bat` just opens the browser instead of spawning a second process.

## How it figures out the project name

It doesn't guess directory names. Four signals, ordered by reliability:

1. **The process command line** — most reliable. `node D:\Projects\my-blog\server.js` already contains the path.
2. **The project's own manifest** — `name` in `package.json`, `vite.config`, `APP_NAME` in `.env`, `pyproject.toml`, the first heading of `README`.
3. **Browser bookmarks and history** — the name *you* gave it when you bookmarked it beats anything auto-generated. History also reveals which deep link you actually use.
4. **The page title** — fallback.

Projects living under a detected project root score highest.

## Telling it where your projects live

Archport auto-detects your home directory plus common code folders on every drive (`Projects`, `code`, `Dev`, `workspace`, `repos`, `工作区` …).

If your projects live somewhere unusual, three ways to add roots:

**1. `config.json`** next to `archport.py` (recommended):

```json
{
  "roots": ["D:\\my-projects", "E:\\work"]
}
```

**2. Environment variable:**

```powershell
$env:ARCHPORT_ROOTS = "D:\my-projects;E:\work"
```

**3. Do nothing.** Bind an individual service from the web UI and it remembers the path.

## Machine-readable output

Open it in a browser and you get HTML. Hit the same URL with `curl` or an AI agent and you get **plain text** — it sniffs the User-Agent. So when someone hands `http://127.0.0.1:7777` to an agent, the agent can just read it.

```bash
curl http://127.0.0.1:7777
```

It also writes a `服务索引.md` file next to the script.

## API

| Path | What it does |
|---|---|
| `/` | HTML for browsers, plain text for scripts |
| `/api/services` | Full list as JSON |
| `/api/start` | Start the service on a port |
| `/api/bind` | Bind a port to a project directory |
| `/api/log/<port>` | Startup log for a service |
| `/favicon.svg` | Icon |

## It won't leak your keys

Lots of services take secrets on the command line: `--token xxx`, `--password xxx`, `--api-key xxx`. Archport records start commands, **but it redacts them in everything it outputs**:

```
启动：node bridge.js --data-dir D:\data --token *** --port 11744
```

So when you hand `http://127.0.0.1:7777` to an agent, or paste a screenshot, your keys stay out of it. The local archive keeps the original — otherwise clicking **Start** would launch it with `***`.

## Limitations

- **Windows only.** Depends on `netstat`, `taskkill`, and `Win32_Process`. macOS and Linux need a different collector.
- Detecting "host-app internal ports" (editors, chat apps opening their own ports) relies on a process-name allowlist. Uncommon apps may be missed.
- The first scan takes 5–15 seconds while it walks the process table.

## Everything stays local

All state (`services.json`, `pins.json`, `labels.json`, `config.json`) lives next to the script as plain text. Nothing is uploaded. Delete those files and you're back to factory settings.

## License

MIT — see [LICENSE](LICENSE).
