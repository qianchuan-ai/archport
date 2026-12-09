# Security Policy

[English](#english) · [简体中文](#中文)

---

## English

### Reporting a vulnerability

**Do not open a public issue.** Use GitHub's private reporting: go to the **Security** tab → **Report a vulnerability**. Or email the address on the maintainer's GitHub profile.

Please include: what the issue is, how to reproduce it, and what an attacker could do with it.

You can expect an initial reply within a few days. This is a side project, not a funded one — thank you for the patience.

### Threat model

Archport binds to **`127.0.0.1` only**. It is designed for one machine, one user.

What that means in practice:

- **Not exposed to your LAN.** There is no `0.0.0.0` binding, no auth, no TLS.
- **Any local process can read it.** Any program on your machine — including an AI agent you pointed at the URL — can read the full service list. There is no authentication and there won't be; the whole point is that an agent can read it.
- **Command lines are redacted.** Archport records start commands, which often contain `--token` / `--password` / `--api-key`. Everything it *outputs* (HTML, plain text, JSON, API responses) replaces those values with `***`. The local `services.json` keeps the original, because starting a service with a redacted token would just fail.
- **`/api/start` executes commands.** It runs the stored start command in the project directory with `shell=True`. That's what makes the "Start" button work. Binding is restricted to known project roots, and a manually-bound command wins over auto-detected ones — but if you bind a directory containing a malicious `start.bat`, you have taught Archport to run it.

### If you find a secret in an issue, screenshot, or log

Say so in the thread without repeating the secret. Rotate the credential — assume it's burned.

---

## 中文

### 报告漏洞

**不要开公开 issue。** 用 GitHub 的私密报告：**Security** 标签页 → **Report a vulnerability**。或者发邮件到维护者 GitHub 主页上的邮箱。

请写清：问题是什么、怎么复现、攻击者能借此做什么。

一般几天内会回复。这是个人项目，不是有经费的项目 —— 感谢耐心。

### 威胁模型

Archport 只监听 **`127.0.0.1`**。它为一个用户、一台机器设计。

具体含义：

- **不暴露在局域网。** 没有 `0.0.0.0` 绑定，没有鉴权，没有 TLS。
- **本机上任何进程都能读它。** 你机器上的任何程序 —— 包括你指向这个地址的 AI agent —— 都能读到完整服务清单。没有身份验证，也不打算加：让 agent 能读正是它的用途。
- **命令行会脱敏。** Archport 记录启动命令，而这些命令里常有 `--token` / `--password` / `--api-key`。它**对外输出的一切**（HTML、纯文本、JSON、接口返回）都会把这些值换成 `***`。本地 `services.json` 保留原文，因为拿打码后的 token 去启动只会失败。
- **`/api/start` 会执行命令。** 它在项目目录下用 `shell=True` 跑存下来的启动命令。这是「启动」按钮能用的原因。绑定范围被限制在已知项目根内，手动绑定的命令优先级高于自动探测 —— 但如果你把一个放着恶意 `start.bat` 的目录绑进来，就等于教会了 Archport 去跑它。

### 如果你在 issue、截图或日志里看到了密钥

在帖子里说明这件事，但不要把密钥再贴一遍。然后轮换那个凭据 —— 当作它已经泄露。
