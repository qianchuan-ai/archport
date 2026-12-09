#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Archport —— 自动发现本机在跑的 web 服务，给出项目名、路径、端口
零依赖，只用 Python 标准库。双击 启动.bat 即可。
"""
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, unquote

def _cli_port():
    """端口优先级：命令行 --port N > 环境变量 ARCHPORT_PORT > 7777。"""
    argv = sys.argv[1:]
    for i, a in enumerate(argv):
        if a in ("--port", "-p") and i + 1 < len(argv):
            try:
                return int(argv[i + 1])
            except ValueError:
                pass
        if a.startswith("--port="):
            try:
                return int(a.split("=", 1)[1])
            except ValueError:
                pass
    try:
        return int(os.environ.get("ARCHPORT_PORT", "7777"))
    except ValueError:
        return 7777


PORT = _cli_port()
BASE = os.path.dirname(os.path.abspath(__file__))
LABELS_FILE = os.path.join(BASE, "labels.json")
TIMEOUT = 0.9
CREATE_NO_WINDOW = 0x08000000

HOST_PROCS = {"svchost.exe", "System", "Weixin.exe", "WeChatAppEx.exe",
              "msedge.exe", "chrome.exe", "firefox.exe",
              "HipsDaemon.exe", "HipsMain.exe", "HipsTray.exe", "QQBrowser.exe"}
BAD = re.compile(r'(AppData|Program Files|\\Windows\\|Tencent|'
                 r'node_modules|site-packages|\\\.venv|\\venv\\|\\bin\\|\\Scripts\\)', re.I)
# 路径里带空格很常见（Program Files、中文目录名），所以引号内先整体抓，
# 没有引号才按空白截断。否则 "C:\Program Files\x\node.exe" 只会剩 C:\Program。
PATH_RE = re.compile(r'"([A-Za-z]:\\[^"]+)"|\'([A-Za-z]:\\[^\']+)\'|([A-Za-z]:\\[^\s"\'<>|;,]+)')


def paths_in(cmd):
    out = []
    for m in PATH_RE.finditer(cmd or ""):
        v = m.group(1) or m.group(2) or m.group(3)
        if v:
            out.append(v)
    return out


# 判断一个目录“像不像项目”：看里面有没有工程标志文件。
# 比猜目录名可靠得多 —— Programs、code、workspace 这类只是装项目的抽屉，
# 抽屉里那层才是项目。
# 进程命令行里经常带 --token xxx、--password xxx 这种。Archport 会把命令行记进档案，
# 再通过 7777 的接口暴露给任何访问者（包括你发给的 agent）。所以展示前一律打码，
# 但本地档案保留原文 —— 否则点「启动」时带着 *** 就起不来了。
_SECRET_ARG_RE = re.compile(
    r"(?P<k>--?(?:access[-_]?token|token|password|passwd|pwd|secret|"
    r"api[-_]?key|apikey|auth|authorization|bearer|key|credentials?))"
    r"(?P<sep>\s*=\s*|\s+)"
    r"(?P<v>\"[^\"]*\"|'[^']*'|\S+)",
    re.I,
)


_BEARER_RE = re.compile(r"(?i)\b(bearer)(\s+)([A-Za-z0-9._~+/=-]{8,})")


def redact_cmd(cmd):
    """把命令行里的凭据值换成 ***，保留键名方便看出它是什么参数。"""
    if not cmd or not isinstance(cmd, str):
        return cmd
    # 先处理 Authorization: Bearer <token> 这种，token 跟 "Bearer" 之间是空格，
    # 不单独处理的话只会把 "Bearer" 打掉，真正的 token 留在后面。
    cmd = _BEARER_RE.sub(lambda m: m.group(1) + m.group(2) + "***", cmd)
    return _SECRET_ARG_RE.sub(lambda m: m.group("k") + m.group("sep") + "***", cmd)


def redact_obj(o):
    """递归给所有 cmd 字段脱敏，只用于输出，不改动内存里的原始数据。"""
    if isinstance(o, dict):
        return {k: (redact_cmd(v) if k == "cmd" else redact_obj(v)) for k, v in o.items()}
    if isinstance(o, list):
        return [redact_obj(x) for x in o]
    return o


_PROJ_MARKERS = (
    ".git", ".hg", "package.json", "pyproject.toml", "requirements.txt",
    "cargo.toml", "go.mod", "pom.xml", "build.gradle", "build.gradle.kts",
    "makefile", "cmakelists.txt", "composer.json", "gemfile", "pubspec.yaml",
    "tsconfig.json", "vite.config.js", "vite.config.ts", "vite.config.mjs",
    "next.config.js", "next.config.mjs", "nuxt.config.ts", "svelte.config.js",
    "manage.py", "app.py", "main.py", "index.html", "readme.md", "readme.txt",
    "docker-compose.yml", "dockerfile",
)
_MARK_CACHE = {}


def _looks_like_project(d):
    hit = _MARK_CACHE.get(d)
    if hit is not None:
        return hit
    ok = False
    try:
        names = {n.lower() for n in os.listdir(d)}
        ok = any(m in names for m in _PROJ_MARKERS)
    except Exception:
        ok = False
    _MARK_CACHE[d] = ok
    return ok

CACHE = {"ts": 0, "services": [], "scanning": False}
LOCK = threading.Lock()


# ---------- 采集 ----------
def sh(cmd):
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                             creationflags=CREATE_NO_WINDOW, timeout=25).stdout
        return out or ""
    except Exception:
        return ""


def listen_ports():
    # 不能用 netstat -p TCP：Windows 下它只列 IPv4，纯 IPv6 监听（vite 默认的 ::1）全漏
    out = sh(["netstat", "-ano"])
    ports = {}
    for line in out.splitlines():
        p = line.split()
        if len(p) >= 5 and p[3] == "LISTENING" and p[0].upper() == "TCP":
            try:
                port = int(p[1].rsplit(":", 1)[-1])
            except Exception:
                continue
            if port == PORT:
                continue
            ports.setdefault(port, p[4])
    return ports


_LAST_PROCS = {}

def proc_table():
    """拿 PID -> (进程名, 完整命令行)。强制 UTF-8 输出，避免中文路径被解坏。
    PowerShell 一卡住返回空表时，沿用上一轮的结果——宁可名字旧一点，
    也不能让所有服务集体掉进「未识别」且无声。"""
    ps = ("$OutputEncoding=[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
          "Get-CimInstance Win32_Process | "
          "Select-Object ProcessId,Name,CommandLine | ConvertTo-Json -Compress")
    for exe in ("powershell", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"):
        try:
            r = subprocess.run([exe, "-NoProfile", "-NonInteractive", "-Command", ps],
                               capture_output=True, timeout=40,
                               creationflags=CREATE_NO_WINDOW)
            raw = r.stdout.decode("utf-8", errors="replace").strip()
            if not raw:
                continue
            v = json.loads(raw)
            if not isinstance(v, list):
                v = [v]
            table = {str(x.get("ProcessId")): (x.get("Name") or "", x.get("CommandLine") or "")
                     for x in v}
            _LAST_PROCS.clear()
            _LAST_PROCS.update(table)
            return table
        except Exception:
            continue
    return _LAST_PROCS


_LINK_HOST = {}   # port -> "127.0.0.1" / "localhost"：这个端口实际能连的主机名


def link_host(port):
    """这个端口该用哪个主机名访问。纯 IPv6 监听的服务只有 localhost 连得上。"""
    return _LINK_HOST.get(port) or "127.0.0.1"


def link_base(port):
    return "http://" + link_host(port) + ":" + str(port)


def fix_url(u, port):
    """把存下来的地址换成现在能连的主机名，没有地址就现拼一个。"""
    h = link_host(port)
    if not u:
        return link_base(port)
    return re.sub(r"^https?://(?:127\.0\.0\.1|localhost|\[::1\])(?=[:/])",
                  "http://" + h, u, count=1)


def http_head(port, path="/"):
    s = None
    hname = "127.0.0.1"
    for host in ("127.0.0.1", "::1"):
        try:
            s = socket.create_connection((host, port), timeout=TIMEOUT)
            hname = "127.0.0.1" if host == "127.0.0.1" else "localhost"
            _LINK_HOST[port] = hname
            break
        except Exception:
            s = None
    if s is None:
        return None
    try:
        s.settimeout(TIMEOUT)
        s.sendall((f"GET {path} HTTP/1.0\r\nHost: {hname}:{port}\r\n"
                   f"Connection: close\r\n\r\n").encode())
        buf = b""
        while len(buf) < 24576:
            c = s.recv(8192)
            if not c:
                break
            buf += c
        t = buf.decode("utf-8", errors="replace")
        head, _, body = t.partition("\r\n\r\n")
        st = 0
        if head.startswith("HTTP/"):
            try:
                st = int(head.split()[1])
            except Exception:
                pass
        return st, body
    except Exception:
        return None
    finally:
        s.close()


_BAD_TITLE_RE = re.compile(
    r"^(service unavailable|bad gateway|gateway time-?out|internal server error|"
    r"not found|forbidden|unauthorized|error|untitled|document|"
    r"welcome to nginx[!]?|iis windows server|index of /.*|"
    r"localhost|127\.0\.0\.1.*|vite.*|webpack.*|react app|vue app)$",
    re.I)


def title_of(b):
    m = re.search(r"<title[^>]*>(.*?)</title>", b, re.I | re.S)
    if not m:
        return ""
    t = re.sub(r"\s+", " ", m.group(1)).strip()[:80]
    # 明显是模板残片 / 标签片段 / 调试字符串，不当名字用
    if re.search(r"[<>{}]|___|data-[a-z]|^tags\.", t, re.I):
        return ""
    # 代理错误页/服务器默认页的标题，也不是项目名
    if _BAD_TITLE_RE.match(t):
        return ""
    return t


def fingerprint(port):
    for name, path, need in (("ComfyUI", "/system_stats", None),
                             ("Gradio", "/config", '"version"'),
                             ("Streamlit", "/_stcore/health", "ok"),
                             ("FastAPI", "/openapi.json", '"openapi"')):
        r = http_head(port, path)
        if r and r[0] == 200 and (need is None or need in r[1].lower()):
            return name
    return ""


def project_of(cmd):
    """返回 (名字, 项目根目录, 依据, 强度 0-3)"""
    if not cmd:
        return "", "", "", 0
    raw = paths_in(cmd)
    # 解释器/运行时的路径不是项目路径。node.exe、python.exe 往往排在命令最前面，
    # 不滤掉的话项目名会被它们抢走（本该认出项目目录，结果显示成 node.exe 所在的版本号目录）。
    paths = [x for x in raw if not re.search(r"\.(exe|dll|bat|cmd|ps1|com)$", x, re.I)]
    if not paths:
        paths = raw

    # 工作区结构：<...>\chats\<某次会话>\... 一级目录是会话号，没有名字价值，
    # 真正有辨识度的是上面那层工作区，所以这条先处理掉。
    for p in paths:
        if "\\chats\\" in p:
            head = p.split("\\chats\\", 1)[0]
            seg = p.split("\\chats\\", 1)[1].split("\\")[0]
            if seg:
                return seg, head + "\\chats\\" + seg, "chats 工作区", 2

    # 最可靠的一条：进程真实的工作路径里，项目根往下那一层就是项目名。
    # 盘根（D:\）底下的一级目录往往是 Programs、code 这类分类目录，
    # 所以盘根取两层：分类目录 + 项目名；具体项目根只取一层。
    for p in paths:
        ap = os.path.abspath(p)
        for root in PROJECT_ROOTS:
            rr = root.rstrip("\\/")
            is_drive = len(rr) <= 2       # "D:" 是盘根，不能喂给 abspath（会被解析成当前目录）
            r = (rr + os.sep) if is_drive else os.path.abspath(rr)
            rp = os.path.normcase(r if r.endswith(os.sep) else r + os.sep)
            try:
                if not os.path.normcase(ap).startswith(rp):
                    continue
            except Exception:
                continue
            parts = ap[len(rp):].split(os.sep)
            if not parts or not parts[0]:
                continue
            low0 = parts[0].lower()
            if parts[0].startswith(".") or low0 in (
                    "node_modules", "appdata", "windows", "program files",
                    "program files (x86)", "temp", "tmp", "users", "home",
                    "programdata", "$recycle.bin", "system volume information",
                    "perflogs", "recovery", "msocache", "config.msi", "usr", "var"):
                continue
            # 从第一层往下找第一个“像项目”的目录（有 .git、package.json 这类标志）。
            # 一层都不像，就停在能看到的最深一层目录上。
            take = 0
            for i in range(1, min(4, len(parts)) + 1):
                cand = os.path.join(r, *parts[:i])
                if not os.path.isdir(cand):
                    break
                take = i
                if _looks_like_project(cand):
                    break
            if not take:
                continue
            return parts[take - 1], os.path.join(r, *parts[:take]), "项目根目录", 3

    for p in paths:
        m = re.match(r'^([A-Za-z]:\\Users\\[^\\]+\\([^\\]+))', p, re.I)
        if m and not BAD.search(p) and not m.group(2).startswith("."):
            return m.group(2), m.group(1), "用户目录项目", 2

    # node_modules 项目：取 node_modules 之前那段作为项目根（排除装在 AppData 里的宿主应用）
    for p in paths:
        if "node_modules" in p:
            head = p.split("node_modules", 1)[0].rstrip("\\")
            if head and not BAD.search(head):
                return head.split("\\")[-1], head, "node 项目根", 2

    for p in paths:
        if BAD.search(p):
            continue
        # 隐藏目录（.cache、.tools 这类）是工具自己的地盘，不是用户项目。
        # 宁可不认，也别拿个 22.23.4-6 这样的版本号目录冒充项目名。
        segs = p.split("\\")[1:]
        if any(x.startswith(".") and x not in (".git", ".github") for x in segs):
            continue
        cut = p.rfind("\\")
        if cut > 3:
            return p[cut + 1:], p[:cut], "普通路径", 1

    return "", "", "", 0


# ---------- 项目文件嗅探：项目自己写的名字，比猜目录名准 ----------
_GENERIC_NAMES = {
    "my-app", "myapp", "app", "web", "client", "frontend", "server",
    "vite-project", "react-app", "next-app", "nuxt-app", "vue-project",
    "typescript-app", "temp", "test", "demo", "example", "project",
    "untitled", "new-project", "my-project", "workspace", "root", "site",
}
_META_CACHE = {}


def proj_meta(path):
    """从项目目录里的 manifest 读作者自己起的名字。
    顺序：package.json > 框架配置 > .env > pyproject/Cargo/go.mod > README。
    返回 (名字, 来源)；读不到返回 ("", "")。
    """
    if not path or not os.path.isdir(path):
        return "", ""
    ck = path.lower()
    now = time.time()
    hit = _META_CACHE.get(ck)
    if hit and now - hit[0] < 300:
        return hit[1], hit[2]

    name = src = ""

    def _read(fn, limit=8000):
        try:
            with open(os.path.join(path, fn), encoding="utf-8", errors="ignore") as f:
                return f.read(limit)
        except Exception:
            return ""

    # 1) package.json 的 name
    txt = _read("package.json")
    if txt:
        try:
            d = json.loads(txt)
            nm = (d.get("name") or "").strip()
            if nm and nm.lower() not in _GENERIC_NAMES and len(nm) <= 40:
                name, src = nm, "package.json"
        except Exception:
            pass

    # 2) 框架配置里显式写的 name / title
    if not name:
        for fn in ("vite.config.ts", "vite.config.js", "vite.config.mjs",
                   "nuxt.config.ts", "next.config.js", "next.config.mjs",
                   "webpack.config.js", "quasar.config.js"):
            txt = _read(fn)
            if not txt:
                continue
            m = re.search(r"""(?:name|title)\s*:\s*['"]([^'"]{2,40})['"]""", txt)
            if m and m.group(1).lower() not in _GENERIC_NAMES:
                name, src = m.group(1), fn
                break

    # 3) .env 里的展示名
    if not name:
        for fn in (".env.local", ".env", ".env.development", ".env.production"):
            txt = _read(fn, 4000)
            if not txt:
                continue
            m = re.search(
                r"^\s*(VITE_APP_TITLE|APP_TITLE|APP_NAME|SITE_NAME|PROJECT_NAME)\s*=\s*(.+)$",
                txt, re.M)
            if m:
                v = m.group(2).strip().strip("\"'").strip()
                if v and len(v) <= 40:
                    name, src = v, fn
                    break

    # 4) Python / Rust / Go
    if not name:
        txt = _read("pyproject.toml")
        if txt:
            m = re.search(r"""^\s*name\s*=\s*["']([^"']{2,40})["']""", txt, re.M)
            if m:
                name, src = m.group(1), "pyproject.toml"
    if not name:
        txt = _read("Cargo.toml")
        if txt:
            m = re.search(r"""^\s*name\s*=\s*["']([^"']{2,40})["']""", txt, re.M)
            if m:
                name, src = m.group(1), "Cargo.toml"
    if not name:
        txt = _read("go.mod")
        if txt:
            m = re.search(r"^module\s+(\S+)", txt, re.M)
            if m:
                name, src = m.group(1).split("/")[-1], "go.mod"

    # 5) README 首个 H1
    if not name:
        for fn in ("README.md", "readme.md", "README.MD", "README.txt"):
            txt = _read(fn, 2000)
            if not txt:
                continue
            m = re.search(r"^#\s+(.{2,40})$", txt, re.M)
            if m:
                name, src = m.group(1).strip(), "README"
                break

    if name:
        name = re.sub(r"\s+", " ", name).strip()
    _META_CACHE[ck] = (now, name, src)
    return name, src


# ---------- 宿主应用内部端口：桌面应用自己开的，不是用户的项目 ----------
_HOST_EXE = {
    "code.exe", "cursor.exe", "figma.exe", "slack.exe",
    "discord.exe", "notion.exe", "postman.exe", "feishu.exe", "lark.exe",
    "dingtalk.exe", "windsurf.exe", "trae.exe", "zed.exe", "obsidian.exe",
    "spotify.exe", "steam.exe", "wechat.exe", "weixin.exe",
    "qq.exe", "telegram.exe", "typora.exe", "linear.exe", "raycast.exe",
}
_HOST_PATH_RE = re.compile(
    r"\\AppData\\Local\\Programs\\[^\\]+\\(versions|resources)\\|"
    r"\\AppData\\Local\\Programs\\[^\\]+\\[^\\]+\.exe|"
    r"\\app\.asar(\.unpacked)?\\|"
    r"\\JianyingHub(MCP)?\\",
    re.I,
)


def is_host_app(exe_name, cmd):
    """桌面应用自己开的内网端口（Electron daemon / 扩展 / 语言服务），
    以及 System 进程占的端口转发（Docker/WSL 之类），都不是用户的项目。"""
    n = (exe_name or "").lower()
    if n in _HOST_EXE or n in ("system", "system idle process", "smss.exe"):
        return True
    if cmd and _HOST_PATH_RE.search(cmd):
        return True
    return False


def load_labels():
    try:
        with open(LABELS_FILE, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


# ---------- 服务档案：服务关了，档案还在 ----------
ARCHIVE_FILE = os.path.join(BASE, "services.json")
ARCHIVE = {}
LOG_DIR = os.path.join(BASE, "logs")


def load_archive():
    global ARCHIVE
    try:
        with open(ARCHIVE_FILE, encoding="utf-8") as f:
            ARCHIVE = json.load(f)
    except Exception:
        ARCHIVE = {}


def save_archive():
    try:
        with open(ARCHIVE_FILE, "w", encoding="utf-8") as f:
            json.dump(ARCHIVE, f, ensure_ascii=False, indent=2)
    except Exception:
        pass


def guess_start(path, port):
    """从项目目录里猜启动方式。返回可直接交给 shell 的命令，猜不出返回空串。"""
    if not path or not os.path.isdir(path):
        return ""
    try:
        files = os.listdir(path)
    except Exception:
        return ""

    low = {f.lower(): f for f in files}

    # ① 现成的启动脚本最可靠
    for f in files:
        n = f.lower()
        if n.endswith((".bat", ".cmd")) and any(k in n for k in ("启动", "start", "run", "launch")):
            return f'"{os.path.join(path, f)}"'

    # ② npm 项目
    pj = os.path.join(path, "package.json")
    if os.path.exists(pj):
        try:
            scripts = json.load(open(pj, encoding="utf-8")).get("scripts", {}) or {}
            for k in ("start", "dev", "serve", "preview"):
                if k in scripts:
                    return f"npm run {k}"
        except Exception:
            pass

    # ③ Python 入口
    for cand in ("app.py", "main.py", "server.py", "run.py", "start.py"):
        if cand in low:
            real = low[cand]
            return f'python "{os.path.join(path, real)}"'
    py_files = [f for f in files if f.lower().endswith(".py") and not f.startswith("_")]
    for f in py_files:
        if any(k in f.lower() for k in ("start", "serve", "app", "main")):
            return f'python "{os.path.join(path, f)}"'

    # ④ 纯静态站
    if "index.html" in low:
        return f"python -m http.server {port}"

    return ""


def _norm(s):
    return re.sub(r'[\s·|｜—–\-_（）()]+', '', s).lower()


def _auto_roots():
    """项目根目录：用户目录 + 各磁盘常见代码目录 + 环境变量 + config.json。

    不写死任何人的路径。三种增加方式：
      · 环境变量 ARCHPORT_ROOTS（用 os.pathsep 分隔）
      · 脚本同目录放 config.json：{"roots": ["D:\\my\\code"]}
      · 什么都不做，靠自动探测
    """
    roots = []
    home = os.path.expanduser("~")
    if home:
        roots.append(home)

    for env in ("ARCHPORT_ROOTS", "ARCHPORT_PROJECT_ROOTS"):
        v = os.environ.get(env)
        if v:
            roots.extend(x.strip().strip('"') for x in v.split(os.pathsep) if x.strip())

    try:
        with open(os.path.join(BASE, "config.json"), encoding="utf-8") as f:
            roots.extend(json.load(f).get("roots") or [])
    except Exception:
        pass

    names = ["Projects", "projects", "Code", "code", "Dev", "dev", "repos",
             "workspace", "Workspace", "src", "Programs", "programs", "tools",
             "工作区", "项目", "代码"]
    if os.name == "nt":
        for drive in "CDEFGH":
            base = drive + ":\\"
            if not os.path.isdir(base):
                continue
            roots.append(base)
            for n in names:
                p = os.path.join(base, n)
                if os.path.isdir(p):
                    roots.append(p)
    else:
        for n in names:
            for p in (os.path.expanduser("~/" + n), "/opt/" + n):
                if os.path.isdir(p):
                    roots.append(p)

    out, seen = [], set()
    for r in roots:
        if not r:
            continue
        try:
            k = os.path.normcase(os.path.abspath(r))
        except Exception:
            continue
        if k not in seen:
            seen.add(k)
            out.append(r)
    # 具体目录排在盘根前面：先精确匹配，匹配不上才用盘根兜底
    out.sort(key=lambda x: (len(x.rstrip("\\/")) <= 2, len(x.rstrip("\\/"))))
    return out


PROJECT_ROOTS = _auto_roots()


_DIR_IDX = {"ts": 0, "map": {}}


def _dir_index(ttl=120):
    """把几个项目根目录的一级子目录建成索引，两分钟内复用。"""
    now = time.time()
    if _DIR_IDX["map"] and now - _DIR_IDX["ts"] < ttl:
        return _DIR_IDX["map"]
    m = {}
    for root in PROJECT_ROOTS:
        if not os.path.isdir(root):
            continue
        try:
            for d in os.listdir(root):
                full = os.path.join(root, d)
                if os.path.isdir(full) and not d.startswith("."):
                    m.setdefault(_norm(d), full)
        except Exception:
            continue
    _DIR_IDX["map"], _DIR_IDX["ts"] = m, now
    return m


def _match_dir(name):
    """按名字给一级目录打分。宁缺勿滥：
    2 字段只认完全相等（'工作台'），不当前缀（否则 'AI' 会抢走 'aico-link'）。"""
    n = _norm(name)
    if len(n) < 2:
        return "", 0
    idx = _dir_index()
    segs = [_norm(s) for s in re.split(r'[·|｜—–]', name)]
    segs = [s for s in segs if len(s) >= 2]
    if not segs:
        return "", 0
    primary, others = segs[0], segs[1:]

    best, best_sc = "", 0
    for nd, full in idx.items():
        if len(nd) < 2:
            continue
        sc = 0
        if nd == primary:
            sc = 100
        elif len(primary) >= 3 and nd.startswith(primary) and len(nd) - len(primary) <= 6:
            sc = 85
        elif len(primary) >= 5 and primary in nd:
            sc = 75
        elif len(nd) >= 4 and nd in n:
            cover = len(nd) / max(len(n), 1)
            if cover >= 0.45:
                sc = 40 + cover * 30
        if not sc:
            for k in others:
                if nd == k:
                    sc = 90
                    break
        if sc > best_sc:
            best, best_sc = full, sc
    return (best, best_sc) if best_sc >= 40 else ("", 0)


def locate_by_name(name, port):
    """按名字定位项目目录；返回 (路径, 启动命令)，命令可能为空。"""
    if not name:
        return "", ""
    full, _ = _match_dir(name)
    if not full:
        return "", ""
    return full, guess_start(full, port)


def node_exe():
    """找一个能用的 node。node 的装法五花八门（系统安装、nvm、fnm、volta、
    安装器装到 LOCALAPPDATA），所以不认死某个路径，逐个试，取最新的那个。"""
    import glob
    import shutil as _sh
    cands = []

    w = _sh.which("node") or _sh.which("node.exe")
    if w and os.path.exists(w):
        cands.append(w)

    # 版本管理器：版本号随升级变，所以按通配符找实际文件，别认死版本
    for pattern in (
        os.path.join(os.path.expanduser("~"), ".nvm", "*", "node.exe"),
        os.path.join(os.environ.get("NVM_HOME", ""), "*", "node.exe"),
        os.path.join(os.environ.get("APPDATA", ""), "fnm", "node-versions",
                     "*", "installation", "node.exe"),
        os.path.join(os.path.expanduser("~"), ".volta", "bin", "node.exe"),
    ):
        try:
            cands.extend(glob.glob(pattern))
        except Exception:
            pass

    for p in (r"C:\Program Files\nodejs\node.exe",
              r"C:\Program Files (x86)\nodejs\node.exe",
              os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs", "nodejs", "node.exe")):
        if p and os.path.exists(p):
            cands.append(p)

    scored = []
    for exe in cands:
        try:
            scored.append((os.path.getmtime(exe), exe))
        except OSError:
            pass
    return max(scored)[1] if scored else ""


def launch(port):
    """按档案里的路径/命令把服务拉起来；没档案就按名字去项目目录里找"""
    rec = ARCHIVE.get(str(port), {})
    path = rec.get("path") or ""
    _rec_cmd = rec.get("cmd") or ""
    # 手写绑定的启动命令永远优先（有些项目入口是 guard.mjs 这种，猜不出来）
    if rec.get("cmd_src") == "manual" and _rec_cmd:
        cmd = _rec_cmd
    # 进程命令行里带着这个端口的，就是它真实的启动方式（vite --port 5271 这种）
    # 比猜出来的 npm run dev 靠谱：后者会跑到默认端口上
    elif _rec_cmd and re.search(r"(?<!\d)" + str(port) + r"(?!\d)", _rec_cmd):
        cmd = _rec_cmd
    else:
        cmd = guess_start(path, port) or _rec_cmd

    # 命令里写的 node 已经不在了（宿主升级换了版本目录）：换成现在能用的那个
    m = re.match(r'^"([^"]*[\\/]node\.exe)"\s*(.*)$', cmd, re.I)
    if m and not os.path.exists(m.group(1)):
        nx = node_exe()
        if nx:
            cmd = f'"{nx}" {m.group(2)}'
    # 裸 node 开头：用户自己的 PATH 里不一定有 node（沙箱里那个不算）
    elif re.match(r'^node(\.exe)?\s+', cmd, re.I):
        nx = node_exe()
        if nx:
            cmd = f'"{nx}" ' + cmd.split(None, 1)[1]

    if not cmd:
        name = rec.get("name") or ""
        if not name:
            bm_byport, _ = read_bookmarks()
            ns = bm_byport.get(port, [])
            name = ns[0] if ns else ""
        found_path, found_cmd = locate_by_name(name, port)
        if found_cmd:
            path, cmd = found_path, found_cmd
            with LOCK:
                r2 = ARCHIVE.setdefault(str(port), {})
                r2["path"] = path
                r2["name"] = r2.get("name") or name
            save_archive()

    if not cmd:
        return False, "", ("没找到这个项目。它还没被探测到过，按名字也没在已知的"
                           "项目根目录里找到同名文件夹。先在它的目录里手动跑一次，"
                           "之后就能记住。")
    os.makedirs(LOG_DIR, exist_ok=True)
    logf = open(os.path.join(LOG_DIR, f"{port}.log"), "ab")

    # 关键：从 PID 启动的子进程容易丢 System32，脚本里的 netstat/cmd 就全废了
    env = os.environ.copy()
    sysroot = os.environ.get("SystemRoot", r"C:\Windows")
    extra = [os.path.join(sysroot, "System32"), sysroot,
             os.path.join(sysroot, "System32", "Wbem"),
             os.path.join(sysroot, "System32", "WindowsPowerShell", "v1.0")]
    env["PATH"] = ";".join(extra) + ";" + env.get("PATH", "")

    try:
        subprocess.Popen(cmd, shell=True, cwd=path if os.path.isdir(path) else BASE,
                         stdout=logf, stderr=subprocess.STDOUT,
                         env=env, creationflags=CREATE_NO_WINDOW)
        logf.close()  # 子进程已继承句柄，父进程这份必须关，否则每次启动漏一个 fd
    except Exception as e:
        return False, cmd, str(e)
    return True, cmd, ""


# ---------- 浏览器收藏夹（真正的名字来源） ----------
def _browser_profiles(name):
    """按当前用户的环境变量拼出各浏览器下的文件路径，不写死用户名。

    收藏夹回答“这个服务叫什么”，历史回答“你现在打开的是哪个页面”。
    换台机器、换个账户，这些路径自动跟着变。
    """
    roots = []
    for env in ("LOCALAPPDATA", "APPDATA"):
        v = os.environ.get(env)
        if v and os.path.isdir(v):
            roots.append(v)
    up = os.environ.get("USERPROFILE") or os.path.expanduser("~")
    if up:
        p = os.path.join(up, "AppData", "Local")
        if p not in roots:
            roots.append(p)

    browsers = [
        r"Microsoft\Edge\User Data",
        r"Google\Chrome\User Data",
        r"BraveSoftware\Brave-Browser\User Data",
        r"Chromium\User Data",
        r"Vivaldi\User Data",
    ]
    profiles = ["Default", "Profile 1", "Profile 2", "Profile 3", "Profile 4"]
    out, seen = [], set()
    for r in roots:
        for b in browsers:
            for prof in profiles:
                p = os.path.join(r, b, prof, name)
                if p not in seen:
                    seen.add(p)
                    out.append(p)
    return out


BOOKMARK_CANDIDATES = _browser_profiles("Bookmarks")
BOOKMARK_TMP = os.path.join(BASE, ".bookmarks_cache.json")
BM_CACHE = {"mtime": 0, "byport": {}, "items": []}

# ---------- 浏览器历史：你现在真正在打开的那个页面 ----------
HISTORY_CANDIDATES = _browser_profiles("History")
HISTORY_TMP = os.path.join(BASE, ".history_cache.sqlite")
HIST_CACHE = {"mtime": 0, "byport": {}}
HIST_MIN_DAYS = 14


def read_history():
    """最近访问过的 127.0.0.1 页面 -> {port: {url, title, ts}}。

    收藏夹回答"这个服务叫什么"，历史回答"你现在打开的是哪个页面"。
    根路径 404、页面挂在深层路径的应用（workbench.html 这类），
    只有靠历史才认得出。
    """
    src = next((p for p in HISTORY_CANDIDATES if os.path.exists(p)), None)
    if not src:
        return {}
    try:
        mtime = os.path.getmtime(src)
    except Exception:
        return HIST_CACHE["byport"]
    if HIST_CACHE["mtime"] == mtime and HIST_CACHE["byport"]:
        return HIST_CACHE["byport"]

    byport = {}
    try:
        import shutil
        import sqlite3
        shutil.copy2(src, HISTORY_TMP)
        con = sqlite3.connect(HISTORY_TMP)
        rows = con.execute(
            "SELECT url, title, last_visit_time FROM urls "
            "WHERE url LIKE 'http://127.0.0.1:%' OR url LIKE 'http://localhost:%' "
            "ORDER BY last_visit_time DESC LIMIT 400").fetchall()
        con.close()
    except Exception:
        return HIST_CACHE["byport"]

    for url, title, t in rows:
        tail = url.split("//", 1)[-1]
        hostpart = tail.split("/", 1)[0]
        m = re.search(r":(\d{2,5})$", hostpart)
        port = int(m.group(1)) if m else 80
        lst = byport.setdefault(port, [])
        if len(lst) >= 6 or any(x["url"] == url for x in lst):
            continue
        ts = int(t / 1000000 - 11644473600) if t else 0
        _tt = (title or "").strip()
        if len(_tt) < 2 or _BAD_TITLE_RE.match(_tt):
            _tt = ""      # "localhost"、报错页这种标题没有信息量
        lst.append({"url": url, "title": _tt, "ts": ts})

    HIST_CACHE["mtime"] = mtime
    HIST_CACHE["byport"] = byport
    return byport


def _walk_bm(node, folder=""):
    if node.get("type") == "url":
        yield node, folder
        return
    f = node.get("name", folder)
    for ch in node.get("children", []) or []:
        yield from _walk_bm(ch, f)


def read_bookmarks():
    """解析收藏夹里的本地服务链接 -> ({port: [名字...]}, [条目...])"""
    src = next((p for p in BOOKMARK_CANDIDATES if os.path.exists(p)), None)
    if not src:
        return {}, []
    try:
        mtime = os.path.getmtime(src)
    except Exception:
        return BM_CACHE["byport"], BM_CACHE["items"]
    if BM_CACHE["mtime"] == mtime:
        return BM_CACHE["byport"], BM_CACHE["items"]

    try:
        import shutil
        shutil.copy2(src, BOOKMARK_TMP)
        data = json.load(open(BOOKMARK_TMP, encoding="utf-8"))
    except Exception:
        return BM_CACHE["byport"], BM_CACHE["items"]

    items = []
    for root in (data.get("roots") or {}).values():
        if not isinstance(root, dict):
            continue
        for node, folder in _walk_bm(root):
            url = node.get("url", "")
            if not re.match(r'^https?://(localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])', url, re.I):
                continue
            tail = url.split("//", 1)[-1]
            m = re.search(r':(\d{2,5})', tail.split("/")[0])
            port = int(m.group(1)) if m else 80
            items.append({"name": (node.get("name") or "").strip(),
                          "url": url, "port": port, "folder": folder})

    byport = {}
    for it in items:
        if it["name"]:
            byport.setdefault(it["port"], [])
            if it["name"] not in byport[it["port"]]:
                byport[it["port"]].append(it["name"])

    BM_CACHE.update({"mtime": mtime, "byport": byport, "items": items})
    return byport, items


def save_labels(d):
    with open(LABELS_FILE, "w", encoding="utf-8") as f:
        json.dump(d, f, ensure_ascii=False, indent=2)


# ---------- 偏好（语言 / 主题）与界面文案 ----------
PREFS_FILE = os.path.join(BASE, "prefs.json")
PREFS = {"lang": "zh", "theme": "dark"}


def load_prefs():
    global PREFS
    try:
        with open(PREFS_FILE, encoding="utf-8") as f:
            p = json.load(f)
        PREFS = {"lang": p.get("lang") if p.get("lang") in ("zh", "en") else "zh",
                 "theme": p.get("theme") if p.get("theme") in ("dark", "light") else "dark"}
    except Exception:
        pass


def save_prefs():
    try:
        with open(PREFS_FILE, "w", encoding="utf-8") as f:
            json.dump(PREFS, f, ensure_ascii=False, indent=2)
    except Exception:
        pass


# ---------- 置顶（常用服务，最多 PIN_MAX 个） ----------
PINS_FILE = os.path.join(BASE, "pins.json")
PINS = []          # 有序端口列表
PIN_MAX = 12


def load_pins():
    global PINS
    try:
        with open(PINS_FILE, encoding="utf-8") as f:
            v = json.load(f)
        # 加载时只做格式过滤，不截断：上限在 /api/pin 里按"当前可见的"算，
        # 否则已经看不见的旧条目会把新加的挤掉
        PINS = [str(x) for x in v
                if str(x).isdigit() or re.match(r"^\d+@[\w-]+$", str(x))]
    except Exception:
        PINS = []


def page_key(port, url=""):
    """一个端口下一个页面一个身份：5975 和 5975@8b5e100c 是两个可分别置顶的东西"""
    if not url:
        return str(port)
    try:
        from urllib.parse import urlparse
        parts = [x for x in urlparse(url).path.strip("/").split("/") if x]
        seg = parts[-2] if len(parts) >= 2 else (parts[0] if parts else "")
        seg = re.sub(r"[^0-9a-zA-Z_-]", "", seg)[:14]
        return f"{port}@{seg}" if seg else str(port)
    except Exception:
        return str(port)


def save_pins():
    try:
        with open(PINS_FILE, "w", encoding="utf-8") as f:
            json.dump(PINS, f, ensure_ascii=False)
    except Exception:
        pass


STRINGS = {
    "zh": {
        "title": "Archport",
        "title_page": "Archport · {n} 个服务在跑",
        "meta_desc": "本机正在运行的本地服务：{list}",
        "meta_run": "{n} 个服务在跑 · 扫描于 {ago} · 耗时 {cost} 秒",
        "btn_copy_index": "复制索引全文",
        "btn_copy_path": "复制索引文件路径",
        "btn_refresh": "刷新页面",
        "btn_show_unk": "显示未识别",
        "btn_hide_unk": "隐藏未识别",
        "unknown_svc": "未知服务",
        "also": "还叫",
        "tag_manual": "人工命名",
        "tag_bookmark": "收藏夹",
        "dot_run": "运行中",
        "dot_err": "响应异常",
        "dot_off": "未启动",
        "off_head": "已收藏但没启动 · {n} 个（点「启动」直接拉起来）",
        "run_head": "在跑 · {n} 个",
        "empty": "没有探测到 HTTP 服务",
        "scanning": "正在扫描本机端口…",
        "copied_index": "已复制，直接粘给 agent",
        "copied_path": "已复制路径",
        "rename_prompt": "给 :{port} 起个名字（留空 = 恢复自动识别）",
        "start_btn": "启动",
        "starting": "启动中…",
        "started": "已拉起",
        "start_fail": "启动失败，看日志",
        "no_cmd": "没有启动命令",
        "confirm_script": "这条命令是脚本：\n\n{cmd}\n\n脚本可能带副作用（比如改系统代理），确定执行吗？",
        "bind_prompt": "没找到这个项目。\n把它的文件夹路径贴进来，只问这一次，之后一直记住：\n\n{msg}",
        "recording": "记录中…",
        "recorded": "已记录",
        "path_bad": "路径不对",
        "go_tip": "收藏这个地址就行：{url}\n端口变了、服务停了，这个链接照样能打开这一页。",
        "state_on": "运行中",
        "state_off": "未启动",
        "open_svc": "打开服务",
        "start_it": "启动它",
        "back_home": "回服务台",
        "last_seen": "上次见到",
        "alias_label": "还叫",
        "notfound_title": "没找到",
        "notfound_body": "这个名字既没在跑，也不在收藏夹和档案里",
        "notfound_back": "回服务台看看现在有什么",
        "notfound_tip": "如果是新做的项目，先在服务台把它跑起来，它会自动被记录，之后这个地址就能用了。",
        "lang_btn": "English",
        "theme_btn": "浅色",
        "llms_title": "Archport · 本地服务索引",
        "gen_time_label": "生成时间",
        "llms_desc": "说明：以下是这台机器当前实际监听并响应 HTTP 的端口。",
        "llms_names": "名字优先来自浏览器收藏夹里的命名，其次来自项目目录名或网页标题。",
        "llms_running": "在跑（{n} 个）",
        "llms_unknown": "未识别（{n} 个，没拿到名字，仅端口和进程）",
        "llms_offline": "已收藏但当前没启动（{n} 个）",
        "llms_usage": "用法：想知道某个端口是什么，在本文里搜端口号即可。",
        "llms_usage2": "想问某个服务在哪，搜名字即可拿到项目路径。",
        "llms_addr": "地址：http://127.0.0.1:{port}",
        "llms_proj": "项目：{path}",
        "llms_unnamed": "进程 {proc}　HTTP {status}",
        "path_lbl": "项目路径",
        "cmd_lbl": "启动命令",
        "last_lbl": "上次见到",
        "pin_section": "常用（已置顶 · {n}/{max}）",
        "pin_btn": "置顶",
        "pin_btn_on": "取消置顶",
        "pin_full": "置顶最多 {max} 个，刚好一屏",
    },
    "en": {
        "title": "Local Service Board",
        "title_page": "Local Service Board · {n} running",
        "meta_desc": "Local services running on this machine: {list}",
        "meta_run": "{n} running · scanned {ago} · took {cost}s",
        "btn_copy_index": "Copy index",
        "btn_copy_path": "Copy index path",
        "btn_refresh": "Refresh",
        "btn_show_unk": "Show unknown",
        "btn_hide_unk": "Hide unknown",
        "unknown_svc": "Unknown service",
        "also": "also known as",
        "tag_manual": "Manual label",
        "tag_bookmark": "Bookmark",
        "dot_run": "Running",
        "dot_err": "Error response",
        "dot_off": "Not started",
        "off_head": "Bookmarked but not running · {n} (click Start to launch)",
        "run_head": "Running · {n}",
        "empty": "No HTTP services detected",
        "scanning": "Scanning local ports…",
        "copied_index": "Copied — paste it to your agent",
        "copied_path": "Path copied",
        "rename_prompt": "Name :{port} (blank = back to auto)",
        "start_btn": "Start",
        "starting": "Starting…",
        "started": "Launched",
        "start_fail": "Failed — check logs",
        "no_cmd": "No start command",
        "confirm_script": "This is a script:\n\n{cmd}\n\nScripts may have side effects (e.g. changing system proxy). Run it?",
        "bind_prompt": "Project not found.\nPaste its folder path — asked once, remembered forever:\n\n{msg}",
        "recording": "Saving…",
        "recorded": "Saved",
        "path_bad": "Bad path",
        "go_tip": "Bookmark this address: {url}\nWorks even if the port or service changes.",
        "state_on": "Running",
        "state_off": "Not started",
        "open_svc": "Open service",
        "start_it": "Start it",
        "back_home": "Back to board",
        "last_seen": "Last seen",
        "alias_label": "Also known as",
        "notfound_title": "Not found",
        "notfound_body": "Not running, and not in bookmarks or archive",
        "notfound_back": "Back to the board",
        "notfound_tip": "New project? Run it on the board first — it gets recorded automatically, then this address works.",
        "lang_btn": "中文",
        "theme_btn": "深色",
        "llms_title": "Local Service Board · Service index",
        "gen_time_label": "Generated",
        "llms_desc": "Note: ports below are actually listening and answering HTTP on this machine.",
        "llms_names": "Names come from browser bookmarks first, then project dirs or page titles.",
        "llms_running": "Running ({n})",
        "llms_unknown": "Unidentified ({n}, no name — port and process only)",
        "llms_offline": "Bookmarked but not running ({n})",
        "llms_usage": "Usage: search a port number here to learn what it is.",
        "llms_usage2": "Search a name to find its project path.",
        "llms_addr": "URL: http://127.0.0.1:{port}",
        "llms_proj": "Project: {path}",
        "llms_unnamed": "process {proc} · HTTP {status}",
        "path_lbl": "Project path",
        "cmd_lbl": "Start command",
        "last_lbl": "Last seen",
        "pin_section": "Pinned · {n}/{max}",
        "pin_btn": "Pin",
        "pin_btn_on": "Unpin",
        "pin_full": "Max {max} pins — one screen",
    },
}

# 紧凑行布局补充的文案
STRINGS["zh"].setdefault("search_ph", "搜索端口、名字、路径…")
STRINGS["en"]["search_ph"] = "Search port, name or path…"
STRINGS["zh"].setdefault("host_head", "应用内部 · {n} 个（桌面应用自己开的端口，不是你的项目）")
STRINGS["en"]["host_head"] = "Host app internal · {n} (ports opened by desktop apps)"
STRINGS["zh"].setdefault("host_tag", "应用内部")
STRINGS["zh"].setdefault("host_hint", "桌面应用内部端口")
STRINGS["en"]["host_tag"] = "app internal"
STRINGS["en"]["host_hint"] = "internal port of a desktop app"
STRINGS["zh"].setdefault("llms_host", "另有 {n} 个桌面应用内部端口（编辑器、聊天工具这类应用自己开的），不是项目，未列入")
STRINGS["en"]["llms_host"] = "Plus {n} desktop-app internal ports (opened by editors, chat apps), omitted"


def scan():
    t0 = time.time()
    ports = listen_ports()
    procs = proc_table()
    labels = load_labels()
    bm_byport, _ = read_bookmarks()
    hist_byport = read_history()

    def one(port):
        pid = ports[port]
        pname, cmd = procs.get(pid, ("?", ""))
        r = http_head(port)
        if r is None:
            return None
        st, body = r
        title = title_of(body)
        # 根路径 404、页面挂在深层路径的应用，只有历史知道你在看哪个页面
        hlist = hist_byport.get(port) or []
        hist = hlist[0] if hlist else {}
        htitle = hist.get("title") or ""
        if htitle and (_BAD_TITLE_RE.match(htitle) or len(htitle) < 3):
            htitle = ""
        # 根路径 404 不等于服务坏了：页面可能只挂在深层路径
        deep = ""
        if hist.get("url"):
            try:
                import urllib.parse as _up
                _pp = _up.urlparse(hist["url"])
                if _pp.port == port and _pp.path and _pp.path != "/":
                    deep = _pp.path + ("?" + _pp.query if _pp.query else "")
                    if st >= 400:
                        r2 = http_head(port, deep)
                        if r2 and 200 <= r2[0] < 400:
                            st = r2[0]
            except Exception:
                pass
        proj, path, how, strength = project_of(cmd)
        # 用户手动绑过的目录更可信：用相对路径启动的进程（python web.py）推不出目录
        _rec = ARCHIVE.get(str(port)) or {}
        if _rec.get("path_src") == "manual" and _rec.get("path"):
            path = _rec["path"]
            if not proj:
                proj = os.path.basename(path.rstrip("\\/"))
                how, strength = "手动绑定", 3
        meta_name, meta_src = proj_meta(path)
        host = is_host_app(pname, cmd)
        # 宿主应用的端口，只要历史证明你真的打开过页面，它就不是后台噪音
        if host and htitle:
            host = False
        fp = "" if strength >= 2 else fingerprint(port)

        # 无名字、连 HTTP 都不应答的端口（聊天工具、系统服务自己开的）
        # 不列——它们只是占了端口，不是服务。有名字（收藏夹/手改）的照列。
        bm_names = bm_byport.get(port, [])
        manual = labels.get(str(port))
        if not (manual or bm_names) and st == 0:
            return None

        # 名字优先级：手改 > 收藏夹 > 路径/标题/指纹
        if manual:
            name, conf, sig = manual, "人工命名", "你改过"
        elif bm_names:
            name, conf, sig = bm_names[0], "收藏夹", "收藏夹里叫这个"
            if len(bm_names) > 1:
                sig = "收藏夹（还叫 " + "、".join(bm_names[1:3]) + "）"
        elif strength >= 3:
            name, conf, sig = proj, "确定", how
        elif meta_name:
            # package.json 的 name 常是 my-app-web 这种技术 slug，
            # 页面标题才是人话，这种情况让标题上位
            _slug = re.fullmatch(r"[a-z0-9][a-z0-9._-]{1,40}", meta_name)
            if (_slug and title and len(title) > 2
                    and not _BAD_TITLE_RE.match(title)
                    and re.search(r"[\u4e00-\u9fff ]", title)):
                name, conf, sig = title, "较可能", "网页标题"
            else:
                name, conf, sig = meta_name, "确定", "项目文件 " + meta_src
        elif htitle:
            name, conf, sig = htitle, "较可能", "浏览器历史"
        elif title and len(title) > 2:
            name, conf, sig = title, "较可能", ("网页标题" if strength < 2
                                               else f"网页标题｜路径 {proj}")
        elif strength >= 2:
            name, conf, sig = proj, "较可能", how
        elif fp:
            name, conf, sig = fp, "较可能", "框架指纹"
        elif proj:
            name, conf, sig = proj, "弱", how
        else:
            name, conf, sig = "", "弱", "无信号"

        # 同一端口下的其他页面：同名只留一个，根路径和无标题的不要
        _seen, _pages = set(), []
        for _x in hlist[1:5]:
            if not _x["title"] or _x["title"] in _seen or _x["title"] == name:
                continue
            if _x["url"].rstrip("/") == f"http://127.0.0.1:{port}":
                continue
            _seen.add(_x["title"])
            _pages.append({"u": _x["url"], "t": _x["title"],
                           "k": page_key(port, _x["url"])})
        row = {"port": port, "proc": pname, "status": st, "name": name,
               "conf": conf, "sig": sig, "path": path, "title": title,
               "manual": bool(manual), "bookmarked": bool(bm_names),
               "host": host, "_pid": pid, "url": fix_url(hist.get("url", ""), port), "deep": deep,
               "pkey": page_key(port, hist.get("url", "")),
               "pages": _pages,
               "aliases": bm_names[1:] if not manual and len(bm_names) > 1 else []}

        # 归档：服务哪天关掉了，名字/路径/启动命令还留着。
        # 手动标签（manual）优先级最高且永不被自动结果覆盖——
        # 否则页面上 ✎ 改的名，服务停掉后详情页就退回收藏夹原名了。
        with LOCK:
            rec = ARCHIVE.setdefault(str(port), {})
            rec["port"] = port
            if manual:
                rec["name"] = manual
            elif name:
                rec["name"] = name
            if path and rec.get("path_src") != "manual":
                # 进程实测最可信；但用户手动绑过的，跑起来也不许覆盖
                rec["path"] = path
                rec["path_src"] = "proc"
            if cmd and rec.get("cmd_src") != "manual":
                rec["cmd"] = cmd
            rec["proc"] = pname
            rec["last_seen"] = time.strftime("%Y-%m-%d %H:%M:%S")

        return row

    with ThreadPoolExecutor(max_workers=24) as ex:
        rows = [x for x in ex.map(one, sorted(ports)) if x]

    # 同一进程开多个端口：其中一个认出名字，其余继承。
    # （ProxyCore 的 7888 控制台 + 7889 局域网订阅端口就是这种）
    by_pid = {}
    for r in rows:
        if not r.get("host") and r.get("_pid"):
            by_pid.setdefault(r["_pid"], []).append(r)
    for _pid, group in by_pid.items():
        if len(group) < 2:
            continue
        src = next((g for g in group if g["name"]), None)
        if not src:
            continue
        for g in group:
            if g is src or g["name"]:
                continue
            g["name"] = src["name"]
            g["conf"] = "同进程"
            g["sig"] = f"同进程另一端口（主端口 :{src['port']}）"
            if src.get("path") and not g.get("path"):
                g["path"] = src["path"]
                g["path_src"] = "proc"
            with LOCK:
                rec = ARCHIVE.setdefault(str(g["port"]), {})
                rec["name"] = g["name"]
                if g.get("path"):
                    rec["path"] = g["path"]
                    rec["path_src"] = "proc"

    rows.sort(key=lambda r: (r["name"] == "", r["port"]))
    for r in rows:
        r.pop("_pid", None)

    # 收藏了但当前没跑 —— 这份清单就是"该拉起来的东西"
    live_ports = {r["port"] for r in rows}
    offline = []
    for p, ns in bm_byport.items():
        if p in live_ports or p == PORT:
            continue
        rec = ARCHIVE.get(str(p), {})
        path = rec.get("path", "")
        cmd = guess_start(path, p) or rec.get("cmd", "")
        # 自动猜的路径如果已经不存在了（目录被删/改名），作废重来，别把错的钉死
        if path and rec.get("path_src") == "guess" and not os.path.isdir(path):
            with LOCK:
                r2 = ARCHIVE.setdefault(str(p), {})
                for k in ("path", "cmd", "path_src", "locate_tried"):
                    r2.pop(k, None)
            rec = ARCHIVE.get(str(p), {})
            path, cmd = "", ""
        # 没路径的，按收藏夹名字去项目根目录找一次；手动绑过的永不覆盖
        if (not path and ns and not rec.get("locate_tried")
                and rec.get("path_src") != "manual"):
            found, _fc = locate_by_name(ns[0], p)
            with LOCK:
                r2 = ARCHIVE.setdefault(str(p), {})
                r2["locate_tried"] = True
                if found:
                    r2["path"] = found
                    r2["path_src"] = "guess"
                    r2["name"] = r2.get("name") or ns[0]
            if found:
                path = found
                cmd = guess_start(found, p) or cmd
        # 手动标签优先当显示名：✎ 改过的名字，停掉后也不许退回收藏夹原名
        manual = labels.get(str(p))
        names = [manual] if manual else ns
        offline.append({"port": p, "names": names,
                        "path": path,
                        "cmd": cmd,
                        "last_seen": rec.get("last_seen", "")})
    # 档案里有、收藏夹里没有、也不在跑的，也列出来
    for p_str, rec in ARCHIVE.items():
        try:
            p = int(p_str)
        except Exception:
            continue
        if p in live_ports or any(o["port"] == p for o in offline):
            continue
        if not rec.get("name"):
            continue
        offline.append({"port": p, "names": [rec["name"]],
                        "path": rec.get("path", ""),
                        "cmd": guess_start(rec.get("path", ""), p) or rec.get("cmd", ""),
                        "last_seen": rec.get("last_seen", "")})
    # 同一项目只留一条：有路径的按路径合并，没路径的按主名字合并，
    # 免得同一个项目占了两个端口（主站 + 后台）时在列表里重复出现两遍
    by_key = {}
    for o in offline:
        if o["path"]:
            key = o["path"]
        elif o["names"]:
            key = _norm(o["names"][0])
        else:
            key = f"__noport__{o['port']}"
        if key in by_key:
            rec = by_key[key]
            for nm in o["names"]:
                if nm not in rec["names"]:
                    rec["names"].append(nm)
            if o["cmd"] and not rec["cmd"]:
                rec["cmd"] = o["cmd"]
            if o["port"] not in rec["ports"]:
                rec["ports"].append(o["port"])
        else:
            o["ports"] = [o["port"]]
            by_key[key] = o
    offline = sorted(by_key.values(),
                     key=lambda x: (not x["cmd"], x["port"]))

    # 死端口清理：30 天没见过、收藏夹和手动标签里也没有的，删掉档案
    # （服务档案的价值在"下次能一键拉起来"，死端口留着只会攒几百条噪音）
    cutoff = time.time() - 30 * 86400
    for k in list(ARCHIVE.keys()):
        try:
            pk = int(k)
        except Exception:
            continue
        if pk in live_ports or pk in bm_byport or k in labels:
            continue
        try:
            seen = ARCHIVE[k].get("last_seen", "")
            t = time.mktime(time.strptime(seen, "%Y-%m-%d %H:%M:%S")) if seen else 0
        except Exception:
            t = 0
        if t and t < cutoff:
            ARCHIVE.pop(k, None)

    save_archive()
    return rows, offline, round(time.time() - t0, 1)


def write_index(rows=None, offline=None):
    """落一份同样的文本到磁盘。agent 读文件比抓网页可靠得多。"""
    txt = llms_text()
    for target in (os.path.join(BASE, "服务索引.md"), r"D:\服务索引.md"):
        try:
            with open(target, "w", encoding="utf-8") as f:
                f.write(txt)
        except Exception:
            pass


def refresher():
    while True:
        try:
            with LOCK:
                CACHE["scanning"] = True
            rows, offline, cost = scan()
            with LOCK:
                CACHE["services"] = rows
                CACHE["offline"] = offline
                CACHE["ts"] = time.time()
                CACHE["cost"] = cost
                CACHE["scanning"] = False
            write_index(rows, offline)
        except Exception as e:
            with LOCK:
                CACHE["scanning"] = False
                CACHE["error"] = str(e)
        time.sleep(12)


# ---------- 页面 ----------
HTML = r"""<!doctype html>
<html lang="zh-CN"><head>
<meta charset="utf-8">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>__TITLE__</title>
<meta name="description" content="__DESC__">
<meta name="generator" content="Archport">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@500;600;700&display=swap" rel="stylesheet">
<style>
:root{
  --bg:#080b14; --panel:rgba(16,22,40,.55); --panel2:rgba(18,25,46,.8);
  --brand:#6c63ff; --cyan:#22d3ee;
  --text:#e7eaf0; --muted:#8b93a7; --faint:#5d667a;
  --line:rgba(108,99,255,.16); --line-hi:rgba(108,99,255,.42);
  --glow1:rgba(108,99,255,.16); --glow2:rgba(34,211,238,.09);
  --header:rgba(8,11,20,.78);
  --h1-grad:linear-gradient(92deg,#fff 8%,#c9c6ff 55%,#8fd8e8);
  --btn-bg:#141a2c; --btn-bg-h:#1b2340; --btn-line:#2c3350; --btn-line-h:#3d4780;
  --pri-grad:linear-gradient(135deg,#6c63ff,#8f7dff);
  --pri-shadow:0 4px 18px rgba(108,99,255,.35);
  --dot-ok:#3ddc84; --dot-ok-shadow:rgba(61,220,132,.6);
  --tag-bg:#1f2533; --tag-line:rgba(255,255,255,.05);
  --proc-dim:#3d4453; --card-glow:rgba(108,99,255,.1);
  --lead-glow:rgba(108,99,255,.2); --off-bg:rgba(10,14,26,.4); --off-line:#2b324e;
  --code-bg:rgba(255,255,255,.04); --code-line:rgba(255,255,255,.06);
  --shadow:rgba(0,0,0,.45);
  --btn-fg:#c9d1e0;
  --radius:20px;
  color-scheme:dark;
}
:root[data-theme=light]{
  --bg:#e7ebf3; --panel:#f7f9fc; --panel2:#fbfcff;
  --brand:#4f46d6; --cyan:#0b7f96;
  --text:#151b2c; --muted:#4e576b; --faint:#616a7d;
  --line:rgba(79,70,214,.16); --line-hi:rgba(79,70,214,.40);
  --glow1:rgba(79,70,214,.07); --glow2:rgba(11,127,150,.05);
  --header:rgba(231,235,243,.9);
  --h1-grad:linear-gradient(92deg,#171338 10%,#4a42c8 60%,#0b7f96);
  --btn-bg:#f2f5fb; --btn-bg-h:#e6ecf8; --btn-line:#d5dbe8; --btn-line-h:#b6c0e0;
  --btn-fg:#2a3247;
  --pri-grad:linear-gradient(135deg,#5a51e0,#7a6ff0);
  --pri-shadow:0 4px 16px rgba(90,81,224,.28);
  --dot-ok:#0e9f4f; --dot-ok-shadow:rgba(14,159,79,.4);
  --tag-bg:#eef1f7; --tag-line:rgba(20,26,43,.08);
  --proc-dim:#6d7689; --card-glow:rgba(79,70,214,.08);
  --lead-glow:rgba(79,70,214,.10); --off-bg:rgba(238,242,249,.75); --off-line:#c9d1e1;
  --code-bg:rgba(20,26,43,.04); --code-line:rgba(20,26,43,.08);
  --shadow:rgba(40,50,90,.10);
}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;color:var(--text);
 font:14px/1.6 -apple-system,"Segoe UI","Microsoft YaHei",sans-serif;
 background:
  radial-gradient(1100px 520px at 85% -12%,var(--glow1),transparent 62%),
  radial-gradient(900px 460px at -8% 108%,var(--glow2),transparent 60%),
  var(--bg)}
header{position:sticky;top:0;z-index:9;background:var(--header);
 backdrop-filter:blur(14px) saturate(1.2);border-bottom:1px solid var(--line);
 padding:16px 28px 14px}
h1{margin:0;font:600 19px/1.2 "Space Grotesk",-apple-system,"Microsoft YaHei",sans-serif;
 letter-spacing:.3px;
 background:var(--h1-grad);
 -webkit-background-clip:text;background-clip:text;color:transparent}
.meta{color:var(--muted);font-size:12px;margin-top:5px}
.bar{display:flex;gap:8px;margin-top:13px;flex-wrap:wrap}
button{background:var(--btn-bg);color:var(--btn-fg);border:1px solid var(--btn-line);border-radius:10px;
 padding:7px 14px;font-size:12.5px;cursor:pointer;transition:background .15s,border-color .15s,color .15s}
button:hover{background:var(--btn-bg-h);border-color:var(--btn-line-h);color:var(--text)}
button.pri{background:var(--pri-grad);border-color:transparent;color:#fff;
 box-shadow:var(--pri-shadow)}
button.pri:hover{filter:brightness(1.12);box-shadow:0 6px 22px rgba(108,99,255,.5)}
main{padding:22px 28px 60px;display:grid;gap:14px;
 grid-template-columns:repeat(auto-fill,minmax(272px,1fr))}
article.card{background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);
 padding:16px 17px 13px;position:relative;min-width:0;height:100%;
 transition:border-color .18s,box-shadow .18s,background .18s}
article.card:hover{border-color:var(--line-hi);background:var(--panel2);
 box-shadow:0 14px 36px var(--shadow),0 0 24px var(--card-glow)}
article.card.lead::before{content:"";position:absolute;inset:0;border-radius:inherit;pointer-events:none;
 background:radial-gradient(240px 110px at 100% 0%,var(--lead-glow),transparent 72%)}
article.card.unknown{opacity:.55}
article.card.unknown:hover{opacity:.9}
.card:has(a.card-link){cursor:pointer}
.card a.card-link::after{content:"";position:absolute;inset:0}
.card a.card-link:focus-visible{outline:none}
.card:has(a.card-link:focus-visible){box-shadow:0 0 0 2px var(--brand),0 14px 36px rgba(0,0,0,.45)}
@media (prefers-reduced-motion: no-preference){
article.card:hover{transform:translateY(-3px)}
article.card,.ren,.lk,.tag,button{transition-timing-function:cubic-bezier(.2,.8,.2,1)}}
.dot{width:7px;height:7px;border-radius:50%;display:inline-block;margin-right:8px;vertical-align:1px}
.ok{background:var(--dot-ok);box-shadow:0 0 8px var(--dot-ok-shadow)}
.warn{background:#f5c451;box-shadow:0 0 8px rgba(245,196,81,.45)}
.off{background:#4c5262}
.pt{font-family:ui-monospace,"Space Grotesk",Consolas,monospace;font-size:12px;color:var(--muted)}
.pt .pnum{color:var(--cyan);font-weight:600}
.pt .proc{color:var(--proc-dim)}
.nm{font:600 15.5px/1.35 "Space Grotesk",-apple-system,"Microsoft YaHei",sans-serif;
 margin:9px 0 3px;word-break:break-all}
a.card-link{color:inherit;text-decoration:none}
a.card-link .nm{color:inherit;display:block}
a.card-link .nm:hover{color:var(--brand)}
.pth{font-family:ui-monospace,Consolas,monospace;font-size:11px;color:var(--faint);
 white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin-top:3px}
.tag{display:inline-block;font-size:10.5px;padding:2px 9px;border-radius:20px;
 background:var(--tag-bg);color:var(--muted);border:1px solid var(--tag-line)}
.tag.m{background:#2a2418;color:#d9a94a;border-color:rgba(217,169,74,.25)}
.tag.d{background:#14251c;color:#4bbf7a;border-color:rgba(75,191,122,.25)}
.foot{display:flex;align-items:center;gap:6px;margin-top:11px;min-height:22px}
.ren,.lk{position:relative;z-index:1;font-size:14px;color:var(--muted);opacity:0;
 transition:opacity .15s;padding:2px 6px;border-radius:6px;cursor:pointer}
article.card:hover .ren,article.card:hover .lk{opacity:.85}
.ren:hover,.lk:hover{background:var(--btn-bg-h);color:var(--text)}
.mini{position:absolute;right:13px;bottom:12px;font-size:11.5px;padding:5px 13px;
 border-radius:8px;background:var(--btn-bg);border:1px solid var(--btn-line);color:var(--muted);cursor:pointer;
 transition:background .15s,color .15s}
.mini:hover{background:var(--btn-bg-h);color:var(--text)}
.mini[disabled]{opacity:.5;cursor:default}
.empty{color:var(--faint);text-align:center;padding:70px 0;grid-column:1/-1}
#pinHead{padding:2px 2px 10px;color:var(--brand);font-size:12.5px;font-weight:600;
 letter-spacing:.4px;display:flex;align-items:center;gap:8px}
#pinHead::before{content:"";width:3px;height:14px;border-radius:2px;background:var(--pri-grad)}
main#pgrid{padding:0 0 4px}
article.card.pinned{border-color:var(--line-hi);
 box-shadow:0 0 0 1px var(--line-hi),0 10px 30px var(--shadow)}
.pinbtn{position:relative;z-index:1;font-size:13px;color:var(--muted);opacity:0;
 transition:opacity .15s;padding:2px 6px;border-radius:6px;cursor:pointer}
article.card:hover .pinbtn{opacity:.85}
article.card.pinned .pinbtn{opacity:1;color:var(--brand)}
.pinbtn:hover{background:var(--btn-bg-h);color:var(--text)}
.pinbtn.on{color:var(--brand)}
#runHead{padding:20px 28px 2px;color:var(--muted);font-size:12.5px;font-weight:600;
 letter-spacing:.4px;display:flex;align-items:center;gap:8px}
#runHead::before{content:"";width:3px;height:14px;border-radius:2px;background:var(--cyan)}
#offHead{padding:26px 28px 4px;color:var(--muted);font-size:12.5px;
 border-top:1px solid var(--line);margin-top:10px}
article.card.off{opacity:.45;border-style:dashed;cursor:default;background:var(--off-bg)}
article.card.off:hover{opacity:.65;border-color:var(--off-line)}
/* ============ 紧凑行布局 v2（覆盖上面卡片式规则） ============ */
header{padding:14px 28px 12px}
.hd{display:flex;align-items:flex-start;justify-content:space-between;gap:20px;flex-wrap:wrap}
.q{flex:0 1 360px;min-width:180px;background:var(--btn-bg);border:1px solid var(--btn-line);
 border-radius:11px;padding:9px 14px;color:var(--text);font-size:13px;outline:none;
 transition:border-color .15s,box-shadow .15s}
.q::placeholder{color:var(--faint)}
.q:focus{border-color:var(--brand);box-shadow:0 0 0 3px var(--glow1)}
.bar{display:flex;justify-content:space-between;align-items:center;gap:10px;margin-top:11px;flex-wrap:wrap}
.bar .grp{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.bar .grp.set{margin-left:auto;border-left:1px solid var(--line);padding-left:14px}
.bar .grp.set button{font-size:12px;padding:6px 12px}
main{display:block;padding:0}
.sec{padding:0 28px}
main#pgrid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px;padding:0 0 10px}
main#grid,main#ogrid{padding:0;display:flex;flex-direction:column;gap:0}
main#hgrid{padding:0;display:flex;flex-direction:column;gap:0}
#hostHead{cursor:pointer;border-top:1px solid var(--line);margin-top:8px;padding:15px 0 5px;color:var(--faint)}
#hostHead::before{background:#6b7488}
.row.host{opacity:.55}
.row.subpage{padding-left:26px;opacity:.82}
.row.subpage .port{opacity:.55}
.row.subpage .nm::before{content:'↳';margin-right:8px;opacity:.45}

.src .more{cursor:pointer;color:#8fb8ff;margin-left:5px;font-style:normal;
  border:1px solid rgba(143,184,255,.35);border-radius:5px;padding:0 4px;font-size:11px}
[data-theme="light"] .src .more{color:#1c5fd0;border-color:rgba(28,95,208,.3)}
#tst{position:fixed;left:50%;bottom:30px;transform:translateX(-50%) translateY(14px);
  background:#2b3247;color:#eef1f7;padding:12px 18px;border-radius:10px;font-size:13px;
  line-height:1.6;opacity:0;pointer-events:none;transition:.22s;z-index:99;
  box-shadow:0 8px 28px rgba(0,0,0,.35);max-width:72vw}
#tst.show{opacity:1;transform:translateX(-50%) translateY(0);pointer-events:auto}
#tst.ok{background:#1d4d33;color:#d6f5e3}
#tst a{color:#9ec5ff;text-decoration:underline;margin-left:4px}
[data-theme="light"] #tst{background:#fff;color:#151b2c;border:1px solid #ccd4e2;
  box-shadow:0 8px 28px rgba(20,30,50,.16)}
[data-theme="light"] #tst.ok{background:#e6f6ec;color:#155f36;border-color:#b9dfc8}
[data-theme="light"] #tst a{color:#1c5fd0}
.row.host:hover{opacity:.85}
@media(max-width:1100px){main#pgrid{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:720px){main#pgrid{grid-template-columns:1fr}}
main#pgrid article.card{padding:13px 15px 11px;border-radius:14px}
main#pgrid .card .nm{margin:7px 0 2px;font-size:15px}
main#pgrid .card .pth{color:var(--muted);opacity:.9;margin-top:2px}
main#pgrid .card .foot{margin-top:10px;min-height:20px;justify-content:space-between}
main#pgrid .card .fb{display:flex;gap:4px;align-items:center;flex-direction:row-reverse}
.secHead{padding:15px 0 5px;margin:0;color:var(--muted);font-size:12px;font-weight:600;
 letter-spacing:.4px;display:flex;align-items:center;gap:9px;user-select:none;border-top:none}
.secHead::before{content:"";width:3px;height:13px;border-radius:2px;background:var(--brand);flex:0 0 auto}
#pinHead{padding:6px 0 4px}
#runHead{padding:15px 0 5px;color:var(--cyan)}
#runHead::before{background:var(--cyan)}
#offHead{padding:15px 0 5px;cursor:pointer;border-top:1px solid var(--line);margin-top:8px}
#offHead::before{background:#4c5262}
.rows{display:flex;flex-direction:column;padding-bottom:6px}
.row{display:grid;grid-template-columns:12px 76px minmax(180px,300px) minmax(0,1fr) 96px auto;
 gap:13px;align-items:center;padding:8px 12px;border-radius:9px;margin:0;
 text-decoration:none;color:inherit;border:1px solid transparent;
 transition:background .12s,border-color .12s}
.row:hover{background:var(--panel2);border-color:var(--line)}
.row .st{width:7px;height:7px;border-radius:50%;background:#4c5262;flex:0 0 auto}
.row .st.ok{background:var(--dot-ok);box-shadow:0 0 7px var(--dot-ok-shadow)}
.row .st.warn{background:#f5c451}
.row .port{font-family:ui-monospace,Consolas,monospace;font-size:12.5px;color:var(--cyan);
 font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin:0}
.row .nm{font:600 14px/1.45 -apple-system,"Segoe UI","Microsoft YaHei",sans-serif;margin:0;
 white-space:nowrap;overflow:hidden;text-overflow:ellipsis;word-break:normal}
.row .sub{font-family:ui-monospace,Consolas,monospace;font-size:11.5px;color:var(--muted);margin:0;
 white-space:nowrap;overflow:hidden;text-overflow:ellipsis;opacity:.85}
.row .src{font-size:10.5px;color:var(--faint);text-align:right;white-space:nowrap;
 overflow:hidden;text-overflow:ellipsis;letter-spacing:.2px}
.row .go{font-size:11.5px;padding:4px 11px;border-radius:7px;background:var(--btn-bg);
 border:1px solid var(--btn-line);color:var(--muted);cursor:pointer;white-space:nowrap}
.row .go:hover{background:var(--btn-bg-h);color:var(--text)}
.row .go[disabled]{opacity:.5;cursor:default}
.acts{display:flex;gap:1px;align-items:center;justify-content:flex-end;opacity:0;transition:opacity .12s}
.row:hover .acts{opacity:1}
.act{font-size:13px;padding:3px 7px;border-radius:6px;cursor:pointer;color:var(--faint);line-height:1}
.act:hover{background:var(--btn-bg-h);color:var(--text)}
.act.on{color:var(--brand)}
.row.pin{border-color:var(--line);background:linear-gradient(90deg,var(--glow1),transparent 45%)}
.row.pin .nm{color:var(--brand)}
.row.off{opacity:.5}
.row.off:hover{opacity:.85}
.row.unk{opacity:.45}
.row.unk:hover{opacity:.8}
/* 浅色主题专项修正 */
:root[data-theme=light] .tag.m{background:#fdf3e0;color:#8a5f0e;border-color:rgba(138,95,14,.22)}
:root[data-theme=light] .tag.d{background:#e4f5eb;color:#1b6f43;border-color:rgba(27,111,67,.20)}
:root[data-theme=light] .row.off{opacity:.62}
:root[data-theme=light] .row .sub{opacity:1;color:#3f4859}
:root[data-theme=light] .row .src{color:#5c6579}
:root[data-theme=light] article.card{box-shadow:0 1px 3px rgba(30,45,90,.05)}
.empty{padding:50px 0;margin:0}
.cnt{color:var(--faint);margin-left:4px;font-weight:400}
.brand{display:flex;align-items:center;gap:11px}
.brand>.mark{width:36px;height:36px;flex:0 0 auto}
@media(max-width:860px){
 .sec{padding:0 14px}
 .row{grid-template-columns:12px 66px minmax(0,1fr) auto;gap:10px}
 .row .sub,.row .src{display:none}
}
</style></head><body>
<header>
  <div class="hd">
    <div class="brand">
      <svg class="mark" viewBox="12 9.5 40 47" aria-hidden="true"><defs><linearGradient id="archportGrad" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="var(--brand,#6c63ff)"/><stop offset="1" stop-color="var(--cyan,#22d3ee)"/></linearGradient></defs><path d="M15 55V30a17 17 0 0 1 34 0v25" fill="none" stroke="url(#archportGrad)" stroke-width="4.6" stroke-linecap="round"/><rect x="22" y="41" width="6.4" height="9" rx="2.2" fill="var(--brand,#6c63ff)" opacity=".42"/><rect x="28.8" y="34" width="6.4" height="16" rx="2.2" fill="var(--cyan,#22d3ee)"/><rect x="35.6" y="41" width="6.4" height="9" rx="2.2" fill="var(--brand,#6c63ff)" opacity=".42"/></svg>
      <div>
        <h1 data-i18n="title">Archport</h1>
        <div class="meta" id="meta">正在扫描…</div>
      </div>
    </div>
    <input id="q" class="q" placeholder="搜索端口、名字、路径…" oninput="applyFilter()">
  </div>
  <div class="bar">
    <div class="grp">
      <button class="pri" onclick="copyIndex()" data-i18n="btn_copy_index">复制索引全文</button>
      <button onclick="copyPath()" data-i18n="btn_copy_path">复制索引文件路径</button>
      <button onclick="location.reload()" data-i18n="btn_refresh">刷新页面</button>
      <button id="btnUnk" onclick="toggleUnknown()" data-i18n="btn_show_unk">显示未识别</button>
    </div>
    <div class="grp set">
      <button id="btnTheme" onclick="toggleTheme()" data-i18n="theme_btn">浅色</button>
      <button id="btnLang" onclick="toggleLang()" data-i18n="lang_btn">English</button>
    </div>
  </div>
</header>
<section class="sec"><div class="secHead" id="pinHead"></div><main id="pgrid"></main></section>
<section class="sec"><div class="secHead" id="runHead"></div><main id="grid"><div class="empty">正在扫描本机端口…</div></main></section>
<section class="sec"><div class="secHead" id="hostHead" onclick="toggleHost()"></div><main id="hgrid"></main></section>
<section class="sec"><div class="secHead" id="offHead" onclick="toggleOff()"></div><main id="ogrid"></main></section>
<script>
let hid=true, offOpen=false, hostOpen=false, _offList=[], _hostList=[], STR={}, LANG="zh";
async function loadPrefs(){
  try{
    const r=await fetch('/api/prefs');const d=await r.json();
    LANG=d.lang||"zh";STR=d.strings||{};
    document.documentElement.lang=LANG==="en"?"en":"zh-CN";
    document.documentElement.dataset.lang=LANG;
    document.documentElement.dataset.theme=d.theme||"dark";
    applyI18n();
    const bt=document.getElementById('btnTheme');
    if(bt)bt.textContent=themeLabel(d.theme||"dark");
  }catch(e){}
}
function t(k,vars){
  let s=STR[k]||"";
  if(vars)for(const kk in vars)s=s.split("{"+kk+"}").join(vars[kk]||"");
  return s;
}
function applyI18n(){
  document.querySelectorAll("[data-i18n]").forEach(el=>{el.textContent=t(el.dataset.i18n)});
  const q=document.getElementById('q');
  if(q&&STR.search_ph)q.placeholder=STR.search_ph;
}
function themeLabel(next){
  if(LANG==="zh")return next==="dark"?"浅色":"深色";
  return next==="dark"?"Light":"Dark";
}
async function toggleLang(){
  const next=LANG==="zh"?"en":"zh";
  await fetch('/api/prefs',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({lang:next})});
  LANG=next;await loadPrefs();load();
}
async function toggleTheme(){
  const next=document.documentElement.dataset.theme==="dark"?"light":"dark";
  await fetch('/api/prefs',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({theme:next})});
  document.documentElement.dataset.theme=next;
  document.getElementById("btnTheme").textContent=themeLabel(next);
}
function fmt(t){if(!t)return'—';const d=(Date.now()/1000-t);
 const su=LANG==='zh'?' 秒前':'s ago',mu=LANG==='zh'?' 分钟前':'m ago';
 return d<60?Math.round(d)+su:Math.round(d/60)+mu}
function dot(s){if(!s)return'off';if(s>=200&&s<400)return'ok';return'warn'}
function esc(s){return (s||'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]))}
async function load(){
  try{
    const r=await fetch('/api/services');const d=await r.json();
    const portCount=(d.services||[]).filter(s=>!s.host).length;   // 数是端口，不是拆出来的页面
    // 一个端口挂多个页面时，其余页面各自成一条，不再藏在 +N 里
    const expanded=[];
    for(const s of (d.services||[])){
      expanded.push(s);
      for(const pg of (s.pages||[])){
        expanded.push(Object.assign({},s,{name:pg.t||pg.u,url:pg.u,deep:'',pages:[],_sub:true,
          pkey:(pg.k||(s.port+'@'+((pg.u.match(/\/([A-Za-z0-9_-]{4,})\/[^\/]*$/)||[])[1]||''))) }));
      }
    }
    d.services=expanded;
    document.getElementById('meta').textContent=
      t('meta_run',{n:portCount,ago:fmt(d.ts),cost:d.cost||'—'});
    const unk=d.services.filter(s=>!s.name&&!s.host).length;
    document.getElementById('btnUnk').textContent=(hid?t('btn_show_unk'):t('btn_hide_unk'))+' ('+unk+')';
    const g=document.getElementById('grid'),pg=document.getElementById('pgrid'),ph=document.getElementById('pinHead');
    const pins=new Set(d.pins||[]);
    if(!d.services.length){g.innerHTML='<div class="empty">'+esc(t('empty'))+'</div>';return}
    function subOf(s){for(const v of [s.path,s.deep,s.title]){if(v&&v!==s.name)return v}return ''}
    function rowHTML(s,pinned){
      const unk=!s.name;
      if(unk&&hid)return'';
      const dstat=(s.status>=200&&s.status<400)?t('dot_run'):(s.status?t('dot_err'):'');
      const sub=subOf(s);
      const key=(s.port+' '+(s.name||'')+' '+(sub||'')+' '+(s.proc||'')).toLowerCase();
      const cls='row'+(pinned?' pin':'')+(unk?' unk':'')+(s._sub?' subpage':'');
      return `<a class="${cls}" href="${esc(s.url)||('http://127.0.0.1:'+s.port)}" target="_blank" rel="noopener" data-k="${esc(key)}">
        <span class="st ${dot(s.status)}" title="${dstat}"></span>
        <span class="port">:${s.port}</span>
        <span class="nm">${esc(s.name)||esc(t('unknown_svc'))}</span>
        <span class="sub">${esc(sub)||'—'}</span>
        <span class="src">${esc((s.manual?t('tag_manual'):(s.bookmarked?t('tag_bookmark'):(s.sig||''))).split('|')[0].trim())}</span>
        <span class="acts">
          <span class="act ${pinned?'on':''}" onclick="togglePin(event,'${s.pkey||s.port}')" title="${pinned?t('pin_btn_on'):t('pin_btn')}">📌</span>
          <span class="act" onclick="rename(event,${s.port},'${esc(s.name).replace(/'/g,'')}')" title="改名字">✎</span>
          ${s.name?`<span class="act" onclick="copyLink(event,'${esc(s.name).replace(/'/g,'')}')" title="${LANG==='zh'?'复制永久链接':'permanent link'}">🔗</span>`:''}
        </span>
      </a>`}
    function pcardHTML(s,pinned){
      const unk=!s.name;if(unk&&hid)return'';
      const dstat=(s.status>=200&&s.status<400)?t('dot_run'):(s.status?t('dot_err'):'');
      return `<article class="card${pinned?' pinned':''}${unk?' unknown':''}">
        <div class="pt"><span class="dot ${dot(s.status)}" title="${dstat}"></span><span class="pnum">:${s.port}</span> <span class="proc">${esc(s.proc)}</span></div>
        <a class="card-link" href="${esc(s.url)||('http://127.0.0.1:'+s.port)}" target="_blank" rel="noopener"><div class="nm">${esc(s.name)||esc(t('unknown_svc'))}</div></a>
        <div class="pth">${esc(subOf(s))||'—'}</div>
        <div class="foot">
          <span class="tag ${s.manual?'m':(s.bookmarked?'d':'')}">${s.manual?t('tag_manual'):(s.bookmarked?t('tag_bookmark'):esc((s.sig||'').split('|')[0].trim()))}</span>
          <span class="fb"><span class="pinbtn on" onclick="togglePin(event,'${s.pkey||s.port}')" title="${t('pin_btn_on')}">📌</span><span class="ren" onclick="rename(event,${s.port},'${esc(s.name).replace(/'/g,'')}')">✎</span>${s.name?`<span class="lk" onclick="copyLink(event,'${esc(s.name).replace(/'/g,'')}')" title="${LANG==='zh'?'复制永久链接':'permanent link'}">🔗</span>`:''}</span>
        </div>
      </article>`}
    function hostRowHTML(s){
      const key=(s.port+' '+(s.proc||'')+' '+(s.path||'')+' '+(s.title||'')).toLowerCase();
      return `<div class="row host" data-k="${esc(key)}">
        <span class="st ${dot(s.status)}"></span>
        <span class="port">:${s.port}</span>
        <span class="nm">${esc(s.name)||esc(s.proc)}</span>
        <span class="sub">${esc(s.path||s.title||'')||esc(t('host_hint'))}</span>
        <span class="src">${esc(t('host_tag'))}</span>
        <span class="acts"></span></div>`}
    const keyOf=s=>String(s.pkey||s.port);
    const pinList=(d.pins||[]).map(String).map(k=>d.services.find(s=>keyOf(s)===k)).filter(s=>s&&s.name);
    pg.innerHTML=pinList.map(s=>pcardHTML(s,true)).join('');
    ph.innerHTML=pinList.length?t('pin_section',{n:pinList.length,max:12}):'';
    const restList=d.services.filter(s=>!pins.has(keyOf(s))&&!s.host);
    _hostList=d.services.filter(s=>s.host&&!pins.has(keyOf(s)));
    g.innerHTML=restList.map(s=>rowHTML(s,false)).join('');
    const hg=document.getElementById('hgrid'),hh=document.getElementById('hostHead');
    if(hg){hg.innerHTML=_hostList.map(s=>hostRowHTML(s)).join('');hg.style.display=hostOpen?'':'none'}
    if(hh){hh.innerHTML=_hostList.length?(esc(t('host_head',{n:_hostList.length}))+' <span class="cnt">'+(hostOpen?'▾':'▸')+'</span>'):'';hh.style.display=_hostList.length?'':'none'}
    const rh=document.getElementById('runHead');
    if(rh){
      const rest=(d.services||[]).filter(s=>!s.host&&!s._sub).length;
      rh.textContent=rest>0?t('run_head',{n:rest}):'';
      rh.style.display=rest>0?'':'none';
    }
    _offList=d.offline||[];
    renderOffline(_offList);
    applyFilter();
  }catch(e){document.getElementById('meta').textContent=t('scanning')}
}
function open_(p){window.open('http://127.0.0.1:'+p,'_blank')}
function toggleOff(){offOpen=!offOpen;renderOffline(_offList);applyFilter()}
function toggleHost(){hostOpen=!hostOpen;load()}
function applyFilter(){
  const el=document.getElementById('q');if(!el)return;
  const q=(el.value||'').trim().toLowerCase();
  const og=document.getElementById('ogrid');
  if(og)og.style.display=q?'':(offOpen?'':'none');
  const hg=document.getElementById('hgrid');
  if(hg)hg.style.display=q?'':(hostOpen?'':'none');
  if(q)document.querySelectorAll('#ogrid .row').forEach(r=>{r.style.display=''});
  document.querySelectorAll('.row').forEach(r=>{
    if(q&&!(r.dataset.k||'').includes(q))r.style.display='none';
    else if(!q)r.style.display='';
  });
  [['pgrid','pinHead'],['grid','runHead'],['hgrid','hostHead'],['ogrid','offHead']].forEach(pair=>{
    const box=document.getElementById(pair[0]),head=document.getElementById(pair[1]);
    if(!box||!head)return;
    if(!q){head.style.removeProperty('display');return}
    const vis=[...box.querySelectorAll('.row')].some(r=>r.style.display!=='none');
    head.style.display=vis?'':'none';
  });
}
function renderOffline(list){
  const g=document.getElementById('ogrid'),h=document.getElementById('offHead');
  if(!list.length){g.innerHTML='';h.textContent='';return}
  h.innerHTML=esc(t('off_head',{n:list.length}))+' <span class="cnt">'+(offOpen?'▾':'▸')+'</span>';
  g.style.display=offOpen?'':'none';
  g.innerHTML=list.map(o=>{
    const more=(o.names.length>1)?o.names.slice(1).join(LANG==='zh'?'、':', '):'';
    const hint=o.cmd||o.path||'';
    const sub=[hint,more?(t('also')+' '+more):''].filter(Boolean).join('  ·  ');
    const key=(o.port+' '+o.names.join(' ')+' '+(sub||'')).toLowerCase();
    return `<div class="row off" data-k="${esc(key)}">
      <span class="st"></span>
      <span class="port">:${o.port}</span>
      <span class="nm">${esc(o.names[0])}</span>
      <span class="sub">${esc(sub)||'—'}</span>
      <span class="src"></span>
      <span class="acts" style="opacity:1"><button class="go" onclick="startSvc(event,${o.port},'${esc(o.cmd||'').replace(/'/g,'')}')">${t('start_btn')}</button></span>
    </div>`}).join('');
}
function toast(msg,ok){
  let el=document.getElementById('tst');
  if(!el){el=document.createElement('div');el.id='tst';document.body.appendChild(el)}
  el.innerHTML=msg;el.className='show'+(ok?' ok':'');
  clearTimeout(window._tt);
  window._tt=setTimeout(()=>{el.className=''},7000);
}
async function showPages(ev,p){
  ev.stopPropagation();ev.preventDefault();
  try{
    const d=await fetch('/api/services').then(r=>r.json());
    const it=(d.services||[]).find(x=>x.port===p);
    if(!it)return;
    const all=[{u:it.url,t:it.name}].concat(it.pages||[]).filter(x=>x.u);
    toast('<b>:'+p+' 这一个端口下有 '+all.length+' 个页面</b>'+
      all.map(x=>'<div style="padding:4px 0"><a href="'+esc(x.u)+'" target="_blank">'+
        esc(x.t||x.u)+'</a><span style="opacity:.5;margin-left:8px">'+esc(x.u.split('//')[1]||'')+'</span></div>').join(''));
  }catch(e){toast('读取失败：'+esc(String(e)))}
}
async function bindPath(p){
  const path=prompt('这个项目的目录（里面有 package.json、启动脚本或 main.py）');
  if(!path||!path.trim())return;
  const post=(u,o)=>fetch(u,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(o)}).then(r=>r.json());
  try{
    const d=await post('/api/bind',{port:p,path:path.trim()});
    toast(d.ok?'已记住 :'+p+' 的目录，再点一次启动':('绑定失败：'+esc(d.msg||'路径不对')),d.ok);
  }catch(e){toast('绑定请求失败：'+esc(String(e)))}
}
async function startSvc(ev,p,cmd){
  ev.stopPropagation();ev.preventDefault();
  if(cmd&&/\.(bat|cmd|ps1|vbs)/i.test(cmd)){
    if(!confirm(t('confirm_script',{cmd})))return;
  }
  const b=ev.target;b.disabled=true;b.textContent=t('starting');
  const post=(u,o)=>fetch(u,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(o)}).then(r=>r.json());
  const loglink='<a href="/api/log/'+p+'" target="_blank">看日志</a>';
  const bindlink='<a href="#" onclick="bindPath('+p+');return false">指定目录</a>';
  try{
    const d=await post('/api/start',{port:p});
    if(!d.ok){
      b.disabled=false;b.textContent=t('start_btn');
      toast('启动失败：'+esc(d.msg||'原因未知')+'　'+bindlink+loglink);
      return;
    }
    b.textContent='等待端口…';
    let up=false;
    for(let i=0;i<18;i++){
      await new Promise(r=>setTimeout(r,1500));
      try{
        const s=await fetch('/api/services').then(r=>r.json());
        const hit=(s.services||[]).find(x=>x.port===p);
        if(hit&&hit.status>=200&&hit.status<400){up=true;break}
      }catch(e){}
    }
    if(up){
      b.textContent=t('started');
      toast(':'+p+' 已启动',true);
      await post('/api/rescan',{});load();
    }else{
      b.disabled=false;b.textContent=t('start_btn');
      toast('命令执行了，但 :'+p+' 27 秒内没监听。多半是启动脚本自己报错。'+loglink);
    }
  }catch(e){
    b.disabled=false;b.textContent=t('start_btn');
    toast('请求失败：'+esc(String(e)));
  }
}
async function copyLink(ev,name){
  ev.stopPropagation();ev.preventDefault();
  const u='http://127.0.0.1:7777/go/'+encodeURIComponent(name);
  try{await navigator.clipboard.writeText(u)}catch(e){}
  const t=ev.target;t.textContent='✓';
  setTimeout(()=>t.textContent='🔗',1200);
}
async function rename(ev,p,cur){
  ev.stopPropagation();ev.preventDefault();
  const v=prompt(t('rename_prompt',{port:p}),cur);
  if(v===null)return;
  await fetch('/api/label',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({port:p,name:v.trim()})});
  load();
}
async function togglePin(ev,p){
  ev.stopPropagation();ev.preventDefault();
  const r=await fetch('/api/pin',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({key:String(p)})});
  const d=await r.json();
  if(!d.ok&&d.msg==='pin_full'){alert(t('pin_full',{max:12}));return}
  load();
}
function toggleUnknown(){hid=!hid;load()}
async function copyIndex(){
  try{
    const r=await fetch('/llms.txt');
    const txt=await r.text();
    await navigator.clipboard.writeText(txt);
    const b=document.querySelector('button.pri');
    b.textContent=t('copied_index');
    setTimeout(()=>{b.textContent=t('btn_copy_index')},2000);
  }catch(e){alert(t('copied_index'))}
}
async function copyPath(){
  const p='D:\\服务索引.md';
  try{await navigator.clipboard.writeText(p)}catch(e){}
  const bs=[...document.querySelectorAll('button')];
  const b=bs.find(x=>x.textContent.includes(LANG==='zh'?'索引文件路径':'index path'));
  if(b){b.textContent=t('copied_path');setTimeout(()=>{b.textContent=t('btn_copy_path')},2000)}
}
loadPrefs();load();setInterval(load,6000);
</script></body></html>"""


DETAIL_CSS = """
:root{
  --bg:#080b14;--panel:rgba(16,22,40,.6);--glow1:rgba(108,99,255,.16);--glow2:rgba(34,211,238,.08);
  --text:#e7eaf0;--muted:#8b93a7;--faint:#5c6478;--label:#6f7a90;--code:#b9c3d6;
  --line:rgba(108,99,255,.16);--btn-bg:#141a2c;--btn-bg-h:#1b2340;--btn-line:#2c3350;
  --pri-grad:linear-gradient(135deg,#6c63ff,#8f7dff);--pri-shadow:0 4px 18px rgba(108,99,255,.35);
  --row-line:rgba(255,255,255,.05);--code-bg:rgba(255,255,255,.04);--code-line:rgba(255,255,255,.06);
  --ok:#3ddc84;--cyan:#22d3ee;--shadow:rgba(0,0,0,.5);--card-glow:rgba(108,99,255,.08);
  color-scheme:dark;
}
:root[data-theme=light]{
  --bg:#eef1f7;--panel:rgba(255,255,255,.86);--glow1:rgba(90,81,224,.09);--glow2:rgba(14,155,181,.05);
  --text:#141a2b;--muted:#5d667a;--faint:#8b93a7;--label:#5d667a;--code:#3a4258;
  --line:rgba(90,81,224,.18);--btn-bg:#ffffff;--btn-bg-h:#f2f4fb;--btn-line:#d8dded;
  --pri-grad:linear-gradient(135deg,#5a51e0,#7a6ff0);--pri-shadow:0 4px 16px rgba(90,81,224,.28);
  --row-line:rgba(20,26,43,.07);--code-bg:rgba(20,26,43,.04);--code-line:rgba(20,26,43,.08);
  --ok:#0e9f4f;--cyan:#0e9bb5;--shadow:rgba(30,40,80,.14);--card-glow:rgba(90,81,224,.10);
}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;
 background:radial-gradient(900px 500px at 80% -10%,var(--glow1),transparent 60%),
 radial-gradient(700px 420px at 0% 110%,var(--glow2),transparent 60%),var(--bg);
 color:var(--text);font:14px/1.7 -apple-system,"Segoe UI","Microsoft YaHei",sans-serif;padding:32px}
.box{width:100%;max-width:660px;background:var(--panel);backdrop-filter:blur(16px) saturate(1.2);
 border:1px solid var(--line);border-radius:24px;padding:36px 38px 32px;
 box-shadow:0 30px 80px var(--shadow),0 0 40px var(--card-glow)}
.st{font-size:12.5px;color:var(--muted);letter-spacing:.5px}
.st b{color:var(--ok);font-weight:600}
.st i{color:#6c7488;font-style:normal}
h1{margin:14px 0 4px;font:600 25px/1.3 "Space Grotesk",-apple-system,"Microsoft YaHei",sans-serif;word-break:break-word}
.port{font-family:ui-monospace,Consolas,monospace;color:var(--cyan);font-size:13px;margin-bottom:26px}
.row{display:flex;gap:14px;padding:12px 0;border-top:1px solid var(--row-line);align-items:flex-start}
.row label{flex:0 0 76px;color:var(--label);font-size:12.5px;padding-top:2px}
.row code{font-family:ui-monospace,Consolas,monospace;font-size:12.5px;color:var(--code);
 word-break:break-all;background:var(--code-bg);border:1px solid var(--code-line);
 padding:4px 10px;border-radius:8px}
.acts{display:flex;gap:10px;margin-top:28px;flex-wrap:wrap}
.btn{display:inline-block;text-decoration:none;border-radius:11px;padding:11px 22px;font-size:13.5px;
 border:1px solid var(--btn-line);background:var(--btn-bg);color:var(--code);cursor:pointer;
 transition:background .15s,color .15s}
.btn:hover{background:var(--btn-bg-h);color:var(--text)}
.btn.pri{background:var(--pri-grad);border-color:transparent;color:#fff;box-shadow:var(--pri-shadow)}
.btn.pri:hover{filter:brightness(1.1)}
.btn[disabled]{opacity:.35;cursor:not-allowed}
.tip{margin-top:22px;font-size:12px;color:var(--faint);line-height:1.7}
.tip b{word-break:break-all;color:var(--muted);font-weight:500}
@media (prefers-reduced-motion: no-preference){.btn{transition-timing-function:cubic-bezier(.2,.8,.2,1)}}
"""

DETAIL_TMPL = """<!doctype html><html lang="__LANG_ATTR__" data-theme="__THEME__"><head><meta charset="utf-8">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>__TITLE__</title><style>__CSS__</style></head><body>
<div class="box">
  <div class="st">__STATE__</div>
  <h1>__NAME__</h1>
  <div class="port">127.0.0.1:__PORT__</div>
  <div class="row"><label>__LBL_PATH__</label><code>__PATH__</code></div>
  <div class="row"><label>__LBL_CMD__</label><code>__CMD__</code></div>
  <div class="row"><label>__LBL_LAST__</label><code>__LAST__</code></div>
  __ALIAS__
  <div class="acts">
    __OPEN__
    __START__
    <a class="btn" href="http://127.0.0.1:__HOMEPORT__">__BACK__</a>
  </div>
  <div class="tip">__TIP__</div>
</div>
<script>
const STRINGS=__STRINGS__,LANG=__LANG__;
function t(k,vars){let s=STRINGS[k]||"";if(vars)for(const kk in vars)s=s.split("{"+kk+"}").join(vars[kk]||"");return s}
async function start(){
  const b=document.getElementById('sb');b.disabled=true;b.textContent=t('starting');
  const r=await fetch('/api/start',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({port:__PORT__})});
  const d=await r.json();
  if(d.ok){b.textContent=t('started');setTimeout(()=>location.reload(),4500)}
  else{b.disabled=false;b.textContent=t('start_fail');document.getElementById('tipx')&&
    (document.getElementById('tipx').textContent=d.msg||'')}
}
</script></body></html>"""


def detail_page(name, port, rec, alive):
    import html as _h
    esc = _h.escape
    lang = PREFS.get("lang", "zh")
    L = STRINGS.get(lang, STRINGS["zh"])

    def s(k, **kw):
        return L[k].format(**kw) if kw else L[k]

    slug = quote_name(name)
    path = rec.get("path") or ""
    cmd = redact_cmd(guess_start(path, port) or rec.get("cmd") or "")
    state = ('<b>● {on}</b>'.format(on=s("state_on")) if alive
             else '<i>○ {off}</i>'.format(off=s("state_off")))
    open_btn = (f'<a class="btn pri" href="{esc(link_base(port))}">{esc(s("open_svc"))}</a>'
                if alive else f'<span class="btn" disabled>{esc(s("state_off"))}</span>')
    if alive:
        start_btn = ''
    else:
        dis = '' if cmd else ' disabled'
        start_btn = f'<button class="btn pri" id="sb" onclick="start()"{dis}>{esc(s("start_it"))}</button>'
    alias = ""
    rec_aliases = rec.get("aliases") or []
    if rec_aliases:
        sep = "、" if lang == "zh" else ", "
        alias = ('<div class="row"><label>{lbl}</label><code>{als}</code></div>'
                 .format(lbl=esc(s("alias_label")), als=esc(sep.join(rec_aliases))))
    tip = s("go_tip", url=f"http://127.0.0.1:{PORT}/go/{slug}")
    return (DETAIL_TMPL
            .replace("__LANG_ATTR__", "en" if lang == "en" else "zh-CN")
            .replace("__STRINGS__", json.dumps(L, ensure_ascii=False))
            .replace("__LANG__", '"%s"' % lang)
            .replace("__THEME__", PREFS.get("theme", "dark"))
            .replace("__CSS__", DETAIL_CSS)
            .replace("__TITLE__", esc(s("title") + " · " + (name or str(port))))
            .replace("__NAME__", esc(name or str(port)))
            .replace("__STATE__", state)
            .replace("__PORT__", str(port))
            .replace("__HOMEPORT__", str(PORT))
            .replace("__LBL_PATH__", esc(L["path_lbl"]))
            .replace("__LBL_CMD__", esc(L["cmd_lbl"]))
            .replace("__LBL_LAST__", esc(L["last_lbl"]))
            .replace("__PATH__", esc(path) or "—")
            .replace("__CMD__", esc(cmd) or "—")
            .replace("__LAST__", esc(rec.get("last_seen", "")) or "—")
            .replace("__ALIAS__", alias)
            .replace("__OPEN__", open_btn)
            .replace("__START__", start_btn)
            .replace("__BACK__", esc(s("back_home")))
            .replace("__TIP__", esc(tip)))


NOTFOUND_TMPL = """<!doctype html><html lang="__LANG_ATTR__" data-theme="__THEME__"><head><meta charset="utf-8">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<title>__NF_TITLE__</title><style>__CSS__</style></head><body>
<div class="box">
  <div class="st"><i>○ __NF_BODY__</i></div>
  <h1>__NAME__</h1>
  <div class="port">__NF_BODY2__</div>
  <div class="acts"><a class="btn pri" href="http://127.0.0.1:__HOMEPORT__">__NF_BACK__</a></div>
  <div class="tip">__NF_TIP__</div>
</div></body></html>"""


def notfound_page(key):
    import html as _h
    esc = _h.escape
    lang = PREFS.get("lang", "zh")
    L = STRINGS.get(lang, STRINGS["zh"])
    return (NOTFOUND_TMPL
            .replace("__LANG_ATTR__", "en" if lang == "en" else "zh-CN")
            .replace("__THEME__", PREFS.get("theme", "dark"))
            .replace("__CSS__", DETAIL_CSS)
            .replace("__NF_TITLE__", esc(L["notfound_title"]))
            .replace("__NF_BODY__", esc(L["notfound_body"]))
            .replace("__NF_BODY2__", esc(L["notfound_body"]))
            .replace("__NF_BACK__", esc(L["notfound_back"]))
            .replace("__NF_TIP__", esc(L["notfound_tip"]))
            .replace("__NAME__", esc(key)))


def quote_name(name):
    from urllib.parse import quote
    return quote(name, safe="")


def llms_text():
    """给 agent 读的纯文本索引。HTML 是给人看的，这个才是给机器看的。
    跟随界面语言：中英文各一份，agent 读哪份都行。"""
    with LOCK:
        rows = list(CACHE["services"])
        offline = list(CACHE.get("offline", []))
        ts = CACHE["ts"]
    L = STRINGS.get(PREFS.get("lang", "zh"), STRINGS["zh"])

    def s(k, **kw):
        return L[k].format(**kw) if kw else L[k]

    when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)) if ts else s("scanning")
    real = [r for r in rows if not r.get("host")]
    hosts = [r for r in rows if r.get("host")]
    out = [
        s("llms_title"),
        f"# {s('gen_time_label')}: {when}",
        s("llms_desc"),
        s("llms_names"),
        "",
        s("llms_running", n=len(real)),
        "",
    ]
    unnamed = [r for r in real if not r["name"]]
    grouped, order = {}, []
    for r in real:
        if not r["name"]:
            continue
        k = r["name"]
        if k in grouped:
            grouped[k]["ports"].append(r["port"])
            if not grouped[k]["path"] and r.get("path"):
                grouped[k]["path"] = r["path"]
        else:
            grouped[k] = {"name": k, "ports": [r["port"]],
                          "path": r.get("path", ""),
                          "aliases": r.get("aliases") or [],
                          "pages": ([{"u": r.get("url", ""), "t": r["name"]}]
                                    + list(r.get("pages") or [])) if r.get("url") else []}
            order.append(k)
    sep = "、" if PREFS.get("lang") == "zh" else ", "
    for k in order:
        g = grouped[k]
        alias = ""
        if g["aliases"]:
            tpl = "（还叫：%s）" if PREFS.get("lang") == "zh" else "(also: %s)"
            alias = tpl % sep.join(g["aliases"])
        out.append(f"- {g['name']}{alias}")
        # 根路径打不开的服务（页面挂在深层路径），地址直接给能用的那个
        _pports = "/".join(str(p) for p in g["ports"])
        _h = link_host(g["ports"][0]) if g["ports"] else "127.0.0.1"
        _adm = s("llms_addr", port=_pports).replace("127.0.0.1", _h)
        _main = g["pages"][0]["u"] if g["pages"] else ""
        if _main.count("/") > 3:
            out.append(_adm.replace("http://" + _h + ":" + _pports, _main))
        else:
            out.append(_adm)
        if g["path"]:
            out.append(s("llms_proj", path=g["path"]))
        if len(g["pages"]) > 1:
            # 一个端口挂多个页面（宿主应用的应用容器就是这样），其余的全列出来
            out.append("  其他页面：" if PREFS.get("lang") == "zh" else "  other pages:")
            for pg in g["pages"][1:]:
                out.append(f"    · {pg['t'] or pg['u']}　{pg['u']}")
        out.append("")

    if unnamed:
        out += [s("llms_unknown", n=len(unnamed)), ""]
        for r in unnamed:
            out.append(f"- :{r['port']}　{s('llms_unnamed', proc=r['proc'], status=r['status'])}")
        out.append("")

    if hosts:
        out += [s("llms_host", n=len(hosts)), ""]

    if offline:
        out += [s("llms_offline", n=len(offline)), ""]
        for o in offline:
            ps = "/".join(str(x) for x in o.get("ports", [o["port"]]))
            out.append(f"- {o['names'][0]}　{s('llms_addr', port=ps)}　（{s('dot_off')}）")
            if o.get("path"):
                out.append(s("llms_proj", path=o["path"]))
            if o.get("cmd"):
                out.append(f"  启动：{redact_cmd(o['cmd'])}")
        out.append("")

    out += [s("llms_usage"), s("llms_usage2")]
    return "\n".join(out)


def render_page():
    """服务端直接把服务列表渲进 HTML。
    这样即使对方不执行 JS，也能从 HTML 里读到全部服务。
    """
    with LOCK:
        rows = list(CACHE["services"])
        offline = list(CACHE.get("offline", []))
        ts = CACHE["ts"]

    named = [r for r in rows if r["name"] and not r.get("host")]

    def _sub(r):
        # 副标题只放跟名字不一样的信息：路径 > 深链 > 网页标题
        for v in (r.get("path"), r.get("deep"), r.get("title")):
            if v and v != r.get("name"):
                return v
        return ""

    def _row_html(r, pinned=False):
        st = "ok" if 200 <= (r.get("status") or 0) < 400 else "warn"
        sub = _sub(r)
        cls = "row pin" if pinned else "row"
        if r.get("_sub"):
            cls += " subpage"
        _u = r.get("url") or ("http://127.0.0.1:" + str(r["port"]))
        _pg = r.get("pages") or []
        _src = ("收藏夹" if r.get("bookmarked") else (r.get("sig") or "")).split("|")[0].strip()
        _more = ""
        return (
            f'<a class="{cls}" href="{html_escape(_u)}" target="_blank" rel="noopener">'
            f'<span class="st {st}"></span>'
            f'<span class="port">:{r["port"]}</span>'
            f'<span class="nm">{html_escape(r["name"])}</span>'
            f'<span class="sub">{html_escape(sub) or "—"}</span>'
            f'<span class="src">{html_escape(_src)}{_more}</span>'
            f'<span class="acts"></span>'
            f'</a>')

    def _pcard_html(r):
        st = "ok" if 200 <= (r.get("status") or 0) < 400 else "warn"
        tag = "收藏夹" if r.get("bookmarked") else (r.get("sig") or "").split("|")[0].strip()
        _u = r.get("url") or ("http://127.0.0.1:" + str(r["port"]))
        return (
            f'<article class="card pinned">'
            f'<div class="pt"><span class="dot {st}"></span>'
            f'<span class="pnum">:{r["port"]}</span> <span class="proc">{html_escape(r["proc"])}</span></div>'
            f'<a class="card-link" href="{html_escape(_u)}" target="_blank" rel="noopener">'
            f'<div class="nm">{html_escape(r["name"])}</div></a>'
            f'<div class="pth">{html_escape(_sub(r)) or "—"}</div>'
            f'<div class="foot"><span class="tag d">{html_escape(tag)}</span>'
            f'<span class="fb"><span class="pinbtn on">📌</span></span></div>'
            f'</article>')

    def _expand(rows):
        """同一端口的其他页面各自成一条，别藏在 +N 里"""
        out = []
        for r in rows:
            out.append(r)
            for pg in (r.get("pages") or []):
                out.append(dict(r, name=pg["t"] or pg["u"], url=pg["u"],
                                deep="", pages=[], _sub=True,
                                pkey=page_key(r["port"], pg["u"])))
        return out

    _all = _expand(named)
    by_key = {(r.get("pkey") or str(r["port"])): r for r in _all}
    pin_cards = [_pcard_html(by_key[k]) for k in PINS if k in by_key]
    rest_cards = [_row_html(r) for r in _all
                  if (r.get("pkey") or str(r["port"])) not in PINS]

    def _host_row(r):
        st = "ok" if 200 <= (r.get("status") or 0) < 400 else "warn"
        return (
            f'<div class="row host">'
            f'<span class="st {st}"></span>'
            f'<span class="port">:{r["port"]}</span>'
            f'<span class="nm">{html_escape(r.get("name") or r["proc"])}</span>'
            f'<span class="sub">{html_escape(r.get("path") or r.get("title") or "")}</span>'
            f'<span class="src">应用内部</span>'
            f'<span class="acts"></span></div>')

    host_rows = [r for r in rows if r.get("host")]
    cards = rest_cards

    off_cards = []
    for o in offline:
        ps = "/".join(str(x) for x in o.get("ports", [o["port"]]))
        hint = redact_cmd(o.get("cmd") or "") or o.get("path") or ""
        off_cards.append(
            f'<div class="row off">'
            f'<span class="st"></span>'
            f'<span class="port">:{ps}</span>'
            f'<span class="nm">{html_escape(o["names"][0])}</span>'
            f'<span class="sub">{html_escape(hint) or "—"}</span>'
            f'<span class="src"></span>'
            f'<span class="acts"></span></div>')

    lang = PREFS.get("lang", "zh")
    theme = PREFS.get("theme", "dark")
    L = STRINGS.get(lang, STRINGS["zh"])

    out = HTML
    out = out.replace('<html lang="zh-CN">',
                      f'<html lang="{"en" if lang == "en" else "zh-CN"}" data-theme="{theme}" data-lang="{lang}">')
    run_n = len([r for r in rows if not r.get("host")])
    out = out.replace("__TITLE__", html_escape(L["title_page"].format(n=run_n)))
    none_html = f'<div class="empty">{html_escape(L["empty"])}</div>'
    out = out.replace(
        '<main id="grid"><div class="empty">正在扫描本机端口…</div></main>',
        f'<main id="grid">{"".join(cards) or none_html}</main>')
    out = out.replace(
        '<div class="secHead" id="runHead"></div>',
        f'<div class="secHead" id="runHead">{html_escape(L["run_head"].format(n=run_n))}</div>'
        if cards else '')
    if pin_cards:
        out = out.replace(
            '<div class="secHead" id="pinHead"></div><main id="pgrid"></main>',
            f'<div class="secHead" id="pinHead">{html_escape(L["pin_section"].format(n=len(pin_cards), max=PIN_MAX))}</div>'
            f'<main id="pgrid">{"".join(pin_cards)}</main>')
    else:
        out = out.replace(
            '<div class="secHead" id="pinHead"></div><main id="pgrid"></main>', '')
    if host_rows:
        out = out.replace(
            '<div class="secHead" id="hostHead" onclick="toggleHost()"></div><main id="hgrid"></main>',
            f'<div class="secHead" id="hostHead" onclick="toggleHost()">{html_escape(L["host_head"].format(n=len(host_rows)))} <span class="cnt">▸</span></div>'
            f'<main id="hgrid" style="display:none">{"".join(_host_row(r) for r in host_rows)}</main>')
    else:
        out = out.replace(
            '<div class="secHead" id="hostHead" onclick="toggleHost()"></div><main id="hgrid"></main>', '')
    out = out.replace(
        '<div class="secHead" id="offHead" onclick="toggleOff()"></div><main id="ogrid"></main>',
        f'<div class="secHead" id="offHead" onclick="toggleOff()">{html_escape(L["off_head"].format(n=len(off_cards)))}</div>'
        f'<main id="ogrid">{"".join(off_cards)}</main>')

    desc = "、".join(f"{r['name']}(:{r['port']})" for r in named)
    out = out.replace("__DESC__", html_escape(L["meta_desc"].format(list=desc)))
    return out


def html_escape(s):
    import html as _h
    return _h.escape(str(s or ""))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        p = urlparse(self.path).path
        if p in ("/favicon.svg", "/favicon.ico"):
            try:
                _svg = open(os.path.join(BASE, "brand", "favicon.svg"), encoding="utf-8").read()
            except Exception:
                _svg = ""
            return self._send(200, _svg, "image/svg+xml; charset=utf-8")
        if p in ("/", "/index.html"):
            ua = (self.headers.get("User-Agent") or "").lower()
            is_browser = any(k in ua for k in ("mozilla", "chrome", "edg", "safari", "firefox"))
            if not is_browser:
                # 抓取工具/脚本：直接给纯文本清单，别让它们解析 HTML
                return self._send(200, llms_text(), "text/plain; charset=utf-8")
            return self._send(200, render_page(), "text/html; charset=utf-8")
        if p == "/api/services":
            with LOCK:
                d = {"services": CACHE["services"], "ts": CACHE["ts"],
                     "cost": CACHE.get("cost", 0), "scanning": CACHE["scanning"],
                     "offline": CACHE.get("offline", []), "pins": list(PINS)}
            return self._send(200, json.dumps(redact_obj(d), ensure_ascii=False))
        if p.startswith("/api/log/"):
            # 启动失败时唯一能说人话的证据：子进程到底吐了什么
            port = p.rsplit("/", 1)[-1]
            fp = os.path.join(LOG_DIR, port + ".log")
            if not os.path.exists(fp):
                return self._send(200, "（这个端口还没有日志）", "text/plain; charset=utf-8")
            try:
                with open(fp, "rb") as f:
                    f.seek(0, 2)
                    sz = f.tell()
                    f.seek(max(0, sz - 6000))
                    raw = f.read()
                txt = raw.decode("utf-8")
            except UnicodeDecodeError:
                txt = raw.decode("gbk", errors="replace")
            except Exception as e:
                txt = "读日志失败: " + str(e)
            return self._send(200, txt, "text/plain; charset=utf-8")

        if p == "/api/prefs":
            with LOCK:
                d = dict(PREFS)
            d["strings"] = STRINGS.get(PREFS.get("lang", "zh"), STRINGS["zh"])
            return self._send(200, json.dumps(d, ensure_ascii=False))
        if p in ("/llms.txt", "/index.txt", "/services.txt"):
            return self._send(200, llms_text(), "text/plain; charset=utf-8")
        if p.startswith("/go/") or p.startswith("/s/"):
            return self.handle_go(p)
        if p.startswith("/open/"):
            try:
                port = int(p.split("/")[-1])
            except Exception:
                return self._send(400, "{}")
            self.send_response(302)
            self.send_header("Location", link_base(port))
            self.end_headers()
            return
        return self._send(404, "{}")

    def handle_go(self, path):
        mode = "go" if path.startswith("/go/") else "s"
        key = unquote(path.split("/", 2)[2] if path.count("/") >= 2 else "").strip()
        if not key:
            return self._send(404, notfound_page("—"), "text/html; charset=utf-8")

        with LOCK:
            services = list(CACHE["services"])
            offline = list(CACHE.get("offline", []))

        hit = (next((s for s in services if s["name"] == key), None)
               or next((s for s in services if str(s["port"]) == key), None)
               or next((s for s in services if key in (s.get("aliases") or [])), None))

        if hit:
            if mode == "go":
                self.send_response(302)
                self.send_header("Location", hit.get("url") or link_base(hit["port"]))
                self.end_headers()
                return
            rec = dict(ARCHIVE.get(str(hit["port"]), {}))
            rec.setdefault("aliases", hit.get("aliases") or [])
            return self._send(200, detail_page(hit["name"], hit["port"], rec, True),
                              "text/html; charset=utf-8")

        off = (next((o for o in offline if str(o["port"]) == key), None)
               or next((o for o in offline if key in o["names"]), None))
        if off:
            rec = dict(ARCHIVE.get(str(off["port"]), {}))
            rec.setdefault("aliases", off["names"][1:])
            return self._send(200, detail_page(off["names"][0], off["port"], rec, False),
                              "text/html; charset=utf-8")

        if key.isdigit() and key in ARCHIVE:
            rec = dict(ARCHIVE[key])
            return self._send(200, detail_page(rec.get("name", ""), int(key), rec, False),
                              "text/html; charset=utf-8")

        return self._send(404, notfound_page(key), "text/html; charset=utf-8")

    def do_POST(self):
        p = urlparse(self.path).path

        if p == "/api/prefs":
            try:
                n = int(self.headers.get("Content-Length", 0))
                body = json.loads(self.rfile.read(n) or b"{}")
            except Exception:
                return self._send(400, '{"ok":false}')
            with LOCK:
                if body.get("lang") in ("zh", "en"):
                    PREFS["lang"] = body["lang"]
                if body.get("theme") in ("dark", "light"):
                    PREFS["theme"] = body["theme"]
            save_prefs()
            return self._send(200, json.dumps({"ok": True}, ensure_ascii=False))

        if p == "/api/pin":
            try:
                n = int(self.headers.get("Content-Length", 0))
                body = json.loads(self.rfile.read(n) or b"{}")
                key = str(body.get("key") or body.get("port") or "").strip()
                if not (key.isdigit() or re.match(r"^\d+@[\w-]+$", key)):
                    return self._send(400, '{"ok":false,"msg":"bad key"}')
            except Exception:
                return self._send(400, '{"ok":false}')
            with LOCK:
                # 只有当前真看得见的条目才占名额（宿主端口、已关掉的别占着）
                live = {str(s.get("pkey") or s["port"])
                        for s in CACHE.get("services", []) if not s.get("host")}
                if key in PINS:
                    PINS.remove(key)
                elif len([k for k in PINS if k in live]) >= PIN_MAX:
                    return self._send(200, json.dumps(
                        {"ok": False, "msg": "pin_full"}, ensure_ascii=False))
                else:
                    PINS.append(key)
            save_pins()
            return self._send(200, json.dumps({"ok": True, "pins": list(PINS)},
                                              ensure_ascii=False))

        if p == "/api/bind":
            try:
                n = int(self.headers.get("Content-Length", 0))
                body = json.loads(self.rfile.read(n) or b"{}")
                port = int(body.get("port"))
                path = (body.get("path") or "").strip().strip('"')
            except Exception:
                return self._send(400, '{"ok":false,"msg":"参数不对"}')
            if not os.path.isdir(path):
                return self._send(200, '{"ok":false,"msg":"这个路径不存在"}')
            # 安全边界：bind 之后 start 会以 shell=True 执行该目录里的启动脚本，
            # 所以只允许绑定到已知的项目根（用户目录、常见代码目录等）之下，
            # 免得把任意目录（比如临时目录里放了恶意 start.bat）钉进档案
            norm = os.path.normcase(os.path.abspath(path))
            _roots = [os.path.normcase(os.path.abspath(r)).rstrip("\\")
                      for r in PROJECT_ROOTS if os.path.isdir(r)]
            if not any(norm == r or norm.startswith(r + "\\") for r in _roots):
                return self._send(200, '{"ok":false,"msg":"只允许绑定已知项目根目录下的路径"'
                                        '（用户目录、常见代码目录，或写进 config.json 的 roots）"}')
            _usercmd = (body.get("cmd") or "").strip()
            cmd = _usercmd or guess_start(path, port)
            with LOCK:
                rec = ARCHIVE.setdefault(str(port), {})
                rec["port"] = port
                rec["path"] = path
                rec["path_src"] = "manual"
                rec.pop("locate_tried", None)
                if cmd:
                    rec["cmd"] = cmd
                    # 手写的启动命令以后不再让自动探测盖掉
                    if _usercmd:
                        rec["cmd_src"] = "manual"
            save_archive()
            try:
                rows, offline, cost = scan()
                with LOCK:
                    CACHE["services"] = rows
                    CACHE["offline"] = offline
                    CACHE["ts"] = time.time()
                    CACHE["cost"] = cost
                write_index(rows, offline)
            except Exception:
                pass
            return self._send(200, json.dumps({"ok": True, "cmd": redact_cmd(cmd)}, ensure_ascii=False))

        if p == "/api/start":
            try:
                n = int(self.headers.get("Content-Length", 0))
                port = int(json.loads(self.rfile.read(n) or b"{}").get("port"))
            except Exception:
                return self._send(400, '{"ok":false,"msg":"参数不对"}')
            ok, cmd, msg = launch(port)
            return self._send(200, json.dumps({"ok": ok, "cmd": redact_cmd(cmd), "msg": msg},
                                              ensure_ascii=False))

        if p == "/api/rescan":
            try:
                rows, offline, cost = scan()
                with LOCK:
                    CACHE["services"] = rows
                    CACHE["offline"] = offline
                    CACHE["ts"] = time.time()
                    CACHE["cost"] = cost
                write_index(rows, offline)
                return self._send(200, '{"ok":true}')
            except Exception as e:
                return self._send(200, json.dumps({"ok": False, "msg": str(e)}))

        if p != "/api/label":
            return self._send(404, "{}")
        try:
            n = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(n) or b"{}")
            port, name = str(body.get("port")), (body.get("name") or "").strip()
        except Exception:
            return self._send(400, '{"ok":false}')
        labels = load_labels()
        if name:
            labels[port] = name
        else:
            labels.pop(port, None)
        save_labels(labels)
        with LOCK:
            for s in CACHE["services"]:
                if str(s["port"]) == port:
                    s["manual"] = bool(name)
                    if name:
                        s["name"], s["conf"], s["sig"] = name, "人工命名", "你改过"
        return self._send(200, '{"ok":true}')


if __name__ == "__main__":
    # 控制台编码不一定是 UTF-8：英文 Windows 和 CI runner 上是 cp1252，
    # 中文一 print 就抛 UnicodeEncodeError，服务还没起来进程就死了。
    # 只改 errors 不改 encoding，让编不了的字变成 ?，输出照常。
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(errors="replace")
        except Exception:
            pass

    # 端口被占就先说清楚，不要静默起一个抢不到端口的进程
    try:
        _p = socket.create_connection(("127.0.0.1", PORT), timeout=1.0)
        _p.close()
        alive = True
    except OSError:
        alive = False
    if alive and "--force" not in sys.argv:
        print(f"端口 {PORT} 已经有 Archport 在跑。")
        print("重复启动会让旧进程继续接请求、你改的代码不生效。")
        print(f"要替换它：先结束占用 {PORT} 的进程，或运行 archport.py --force")
        sys.exit(1)

    load_archive()   # 不加载的话，重启后手绑的路径/启动命令会被扫描结果覆盖掉
    load_prefs()
    load_pins()
    threading.Thread(target=refresher, daemon=True).start()
    srv = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    print(f"Archport 已启动 → http://127.0.0.1:{PORT}")
    print("按 Ctrl+C 停止")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n已停止")
