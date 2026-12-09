# Contributing to Archport

[English](#english) · [简体中文](#中文)

---

## English

Thanks for wanting to help. Issues and pull requests in **English or Chinese** are both welcome.

### Reporting a bug

Open an issue and include:

1. What you expected, and what happened instead.
2. Your Windows version and `python --version`.
3. The relevant part of the list page — **redact your paths and tokens first**.

If a service wasn't detected, the most useful thing you can attach is the process command line:

```powershell
Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like "*<port>*" } |
  Select-Object ProcessId, Name, CommandLine | Format-List
```

### Suggesting a feature

Say what you were trying to do, not just what to build. "I want to know which service is eating my RAM" is more useful than "add a memory column".

### Pull requests

- Keep it to one concern per PR.
- It's a single file by design. Unless there's a strong reason, changes belong in `archport.py`, not in new modules.
- **No third-party dependencies.** Standard library only. This is the main reason people can run it by double-clicking.
- Run it before submitting:

  ```bash
  python -m py_compile archport.py
  python archport.py --port 17777
  ```

  Then check `http://127.0.0.1:17777` and `curl http://127.0.0.1:17777`.

- Match the surrounding style. Comments explain *why*, not *what*.
- Don't commit generated data: `services.json`, `pins.json`, `labels.json`, `config.json`, `logs/`, `服务索引.md`. They're gitignored; keep it that way.

### Things that are intentionally out of scope

- macOS / Linux support (would need a separate collector; happy to review a PR that adds one cleanly).
- A GUI or tray app. The browser is the GUI.
- Storing anything remotely.

### Security

Don't open a public issue for a security problem. See [SECURITY.md](SECURITY.md).

---

## 中文

欢迎参与。**中英文**的 issue 和 PR 都接受。

### 报 bug

开个 issue，写清三件事：

1. 你期望什么，实际发生了什么。
2. Windows 版本和 `python --version`。
3. 清单页的相关部分 —— **先把路径和 token 打码**。

如果是某个服务没被识别出来，最有用的信息是它的进程命令行：

```powershell
Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like "*<端口>*" } |
  Select-Object ProcessId, Name, CommandLine | Format-List
```

### 提需求

说你想解决什么问题，而不是直接说要什么功能。「我想知道哪个服务在吃我的内存」比「加一个内存列」有用得多。

### 提交 PR

- 一个 PR 只做一件事。
- 这个项目有意保持单文件。除非有强理由，改动都放进 `archport.py`，不要拆成新模块。
- **不引入第三方依赖。** 只用标准库。这是别人能双击就跑的根本原因。
- 提交前自己跑一遍：

  ```bash
  python -m py_compile archport.py
  python archport.py --port 17777
  ```

  然后访问 `http://127.0.0.1:17777`，再 `curl http://127.0.0.1:17777` 看纯文本版。

- 跟周围的风格保持一致。注释写**为什么**，不写**是什么**。
- 不要提交运行时生成的数据：`services.json`、`pins.json`、`labels.json`、`config.json`、`logs/`、`服务索引.md`。它们已经在 `.gitignore` 里了。

### 明确不做的事

- macOS / Linux 支持（需要另写一套采集层；如果有人能干净地加上，欢迎提 PR）。
- 独立 GUI 或托盘程序。浏览器就是界面。
- 把任何数据存到远端。

### 安全问题

不要开公开 issue。见 [SECURITY.md](SECURITY.md)。
