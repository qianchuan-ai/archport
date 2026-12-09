# Archport

![Platform](https://img.shields.io/badge/platform-Windows-0078D6?style=flat-square)
![Python](https://img.shields.io/badge/python-3.8%2B-3776AB?style=flat-square)
![Dependencies](https://img.shields.io/badge/dependencies-none-22D3EE?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-3DA639?style=flat-square)
[![CI](https://github.com/qianchuan-ai/archport/actions/workflows/ci.yml/badge.svg)](https://github.com/qianchuan-ai/archport/actions/workflows/ci.yml)

**你电脑上开着十几个本地服务，重启之后收藏夹里全是死链。**

Archport 记得每个端口是什么。

[English](README.md) · [简体中文](README.zh-CN.md)

![Archport 界面](docs/screenshot.png)

一个 Python 文件，零依赖，双击就跑。

打开 `http://127.0.0.1:7777`，看到的是这样一份清单：

```
在跑（12 个）

- my-blog · 个人博客
  地址：http://127.0.0.1:3000
  项目：D:\Projects\my-blog

- 数据看板
  地址：http://127.0.0.1:8080
  项目：D:\Projects\dashboard
```

不只是端口号。它告诉你这个端口背后是哪个项目、在哪个目录、怎么再把它拉起来。

## 解决什么问题

**周一收藏了 `localhost:5199`，周二点开是死链。** 你得先想起来那是什么项目，找到目录，再从里面翻出启动命令。

**把 `http://127.0.0.1:5975` 发给同事或 AI agent，对方什么都看不到。** 因为 HTTP 是请求-响应：服务没跑，就没有任何响应。这是协议决定的，绕不过去。

Archport 换了一条路：把端口和项目的对应关系**存在本地**。所以服务停着也能告诉你它是什么、在哪、怎么启动。

## 快速开始

需要 Python 3.8+。

**Windows：双击 `start.bat`。**

命令行也行：

```bash
python archport.py
```

然后打开 `http://127.0.0.1:7777`。

换端口：

```bash
python archport.py --port 8888
```

如果已经在跑，`start.bat` 只会打开浏览器，不会重复起一个进程。

## 它怎么认出项目名

不靠猜目录名。四条线索，按可靠性排序：

1. **进程的命令行路径** —— 最准。`node D:\Projects\my-blog\server.js` 里直接就有项目路径。
2. **项目自己的 manifest** —— `package.json` 的 `name`、`vite.config`、`.env` 里的 `APP_NAME`、`pyproject.toml`、`README` 的第一个标题。
3. **浏览器收藏夹和历史** —— 你收藏时自己起的名字，比任何自动命名都准。历史还能告诉你哪个深层页面是你真正在用的。
4. **网页标题** —— 兜底。

项目放在被识别出的「项目根目录」下面时，得分最高。

## 告诉它你的项目放哪

默认会自动探测：用户目录，加上各磁盘上的常见代码目录（`Projects`、`code`、`Dev`、`workspace`、`repos`、`工作区` 等）。

如果你的项目放在别处，三种方式补：

**一、`config.json`**，放在 `archport.py` 同目录（推荐）：

```json
{
  "roots": ["D:\\我的项目", "E:\\work"]
}
```

**二、环境变量：**

```powershell
$env:ARCHPORT_ROOTS = "D:\我的项目;E:\work"
```

**三、什么都不做。** 在页面上单独绑定某个服务，它会记住那个路径。

## 给 AI 用的机读接口

用浏览器访问返回 HTML。用 `curl` 或 AI agent 访问同一个地址，返回的是**纯文本**，看 User-Agent 判断。所以别人把 `http://127.0.0.1:7777` 交给一个 agent，那个 agent 直接读得懂。

```bash
curl http://127.0.0.1:7777
```

同目录也会生成一份 `服务索引.md`。

## 接口

| 路径 | 作用 |
|---|---|
| `/` | 浏览器给 HTML，脚本给纯文本 |
| `/api/services` | 完整清单的 JSON |
| `/api/start` | 启动某个端口的服务 |
| `/api/bind` | 把端口绑到一个项目目录 |
| `/api/log/<port>` | 看某个服务的启动日志 |
| `/favicon.svg` | 图标 |

## 不会把你的密钥抖出去

很多服务启动时把密钥写在命令行里：`--token xxx`、`--password xxx`、`--api-key xxx`。Archport 会记录启动命令，**但对外输出时一律打码**：

```
启动：node bridge.js --data-dir D:\data --token *** --port 11744
```

所以你把 `http://127.0.0.1:7777` 交给一个 agent，或者截个图发出去，都看不到密钥。本地档案保留原文，否则点「启动」就会带着 `***` 起不来。

## 已知限制

- **只支持 Windows。** 依赖 `netstat`、`taskkill`、`Win32_Process`。macOS 和 Linux 要换一套采集层。
- 判断「宿主应用内部端口」（编辑器、聊天软件自己开的）靠进程名白名单，冷门应用可能漏判。
- 首次扫描要遍历进程表，大约 5–15 秒。

## 数据都在本地

所有状态（`services.json`、`pins.json`、`labels.json`、`config.json`）都以纯文本形式放在脚本同目录。不上传任何地方。删掉这些文件就恢复出厂状态。

## License

MIT，见 [LICENSE](LICENSE)。
