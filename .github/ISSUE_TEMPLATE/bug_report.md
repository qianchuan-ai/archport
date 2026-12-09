---
name: Bug report
about: Something isn't detected, or the UI misbehaves
title: '[Bug] '
labels: bug
---

<!--
中文也可以，直接写中文就行。 / Chinese is fine too — just write in Chinese.
Please redact paths and tokens before pasting anything.
贴之前请把路径和 token 打码。
-->

**What happened**

<!-- A clear description. If a service wasn't detected, say which one and what port it was on. -->

**What you expected**

**Environment**

- Windows version:
- `python --version`:
- Archport version / commit:
- Port Archport is running on:

**How to reproduce**

1.
2.
3.

**The process that wasn't picked up (if relevant)**

```powershell
Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like "*<PORT>*" } |
  Select-Object ProcessId, Name, CommandLine | Format-List
```

```text
paste the output here, with paths and tokens redacted
```

**Screenshots**

<!-- Optional. Redact paths, service names, and anything from services.json. -->
