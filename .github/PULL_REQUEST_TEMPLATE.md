## What this does

<!-- One paragraph. What changed and why. / 这个 PR 做了什么、为什么。 -->

## Related issue

<!-- Fixes #123 / Closes #123 -->

## Checklist

- [ ] One concern per PR / 一个 PR 只做一件事
- [ ] No third-party dependencies — standard library only / 没有引入第三方依赖
- [ ] `python -m py_compile archport.py` passes / 通过
- [ ] Ran it and checked `http://127.0.0.1:<port>` and `curl http://127.0.0.1:<port>` / 跑过并检查了两种输出
- [ ] No generated data committed (`services.json`, `pins.json`, `labels.json`, `config.json`, `logs/`, `服务索引.md`) / 没有提交运行时数据
- [ ] If it touches output paths: secrets still redacted / 如果改了输出路径，密钥仍然打码

## Screenshots / 截图

<!-- For UI changes. Redact paths and service names. 界面改动请附图，记得打码。 -->
