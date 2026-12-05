# -*- coding: utf-8 -*-
"""
局域网离线账本 · 本地数据服务（零依赖，仅用 Python 标准库）

功能：
  1. 静态托管 index.html（统一页面：账本 + 密码本 + 账号）
  2. 多用户账号：注册 / 登录 / 会话令牌（密码用 PBKDF2-SHA256 加盐保存）
  3. 每个用户独立的数据目录：账本 ledger.json、密码本 vault.json
  4. 数据全部落在本机 data/ 目录，不联网、不上云

启动：
  python server.py
  然后局域网内其它设备浏览器访问： http://<本机IP>:53825
"""
import os
import sys
import json
import time
import shutil
import hashlib
import hmac
import secrets
import threading
from datetime import datetime
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from urllib.parse import urlparse

APP_VERSION = "2.6.8"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
# DATA_DIR 可由环境变量覆盖（飞牛应用挂持久化目录时使用）；本地直接运行则写同级 data/
DATA_DIR = os.environ.get("DATA_DIR") or os.path.join(BASE_DIR, "data")
INDEX_FILE = os.path.join(BASE_DIR, "index.html")

USERS_DIR = os.path.join(DATA_DIR, "users")
REGISTRY_FILE = os.path.join(DATA_DIR, "users.json")
SESSIONS_FILE = os.path.join(DATA_DIR, "sessions.json")
LEGACY_LEDGER = os.path.join(DATA_DIR, "ledger.json")
LEGACY_VAULT = os.path.join(DATA_DIR, "vault.json")

PORT = int(os.environ.get("PORT", "53825"))

# 图标 / 清单等静态资源白名单：只放行这几个固定文件，不做目录浏览
STATIC_FILES = {
    "/favicon.svg": ("favicon.svg", "image/svg+xml"),
    "/favicon.ico": ("favicon-32.png", "image/png"),
    "/favicon-32.png": ("favicon-32.png", "image/png"),
    "/apple-touch-icon.png": ("apple-touch-icon.png", "image/png"),
    "/apple-touch-icon-precomposed.png": ("apple-touch-icon.png", "image/png"),
    "/icon-192.png": ("icon-192.png", "image/png"),
    "/icon-512.png": ("icon-512.png", "image/png"),
    "/manifest.webmanifest": ("manifest.webmanifest", "application/manifest+json"),
}

LEDGER_DEFAULT = {"__empty__": True}
VAULT_DEFAULT = {"rows": []}
VAULT_ID = "__vault_v__"  # 密码本校验行（含盐），用来判断「是否已有密码本」

# 账号密码：PBKDF2-HMAC-SHA256，20 万次（由标准库 hashlib 实现，速度很快）
PBKDF2_ITER = 200000
MIN_PASSWORD = 6
MAX_USERNAME = 24
MIN_USERNAME = 2

SESSION_TTL = 30 * 24 * 3600  # 30 天，够用又不至于长期有效

_write_lock = threading.Lock()
_registry_lock = threading.Lock()
_sessions = {}  # token -> {"user": str, "expires": float, "last": float}


# ---------------------------------------------------------------- 基础工具
def ensure_data():
    os.makedirs(DATA_DIR, exist_ok=True)
    os.makedirs(USERS_DIR, exist_ok=True)


def read_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def atomic_write_json(path, obj):
    """先写临时文件再替换，避免中途断电导致数据损坏。"""
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def now_iso():
    return datetime.now().isoformat(timespec="seconds")


# ---------------------------------------------------------------- 账号
def hash_password(password, salt=None, iterations=PBKDF2_ITER):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), iterations)
    return "pbkdf2_sha256$%d$%s$%s" % (iterations, salt, digest.hex())


def check_password(password, stored):
    try:
        algo, iterations, salt, digest = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        calc = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                                   bytes.fromhex(salt), int(iterations)).hex()
        return hmac.compare_digest(calc, digest)
    except Exception:
        return False


def load_registry():
    data = read_json(REGISTRY_FILE, {"users": {}})
    if not isinstance(data, dict) or not isinstance(data.get("users"), dict):
        data = {"users": {}}
    return data


def save_registry(data):
    atomic_write_json(REGISTRY_FILE, data)


def user_dirname(username):
    """用哈希做目录名，避免用户名里的特殊字符影响路径。"""
    return hashlib.sha256(username.strip().lower().encode("utf-8")).hexdigest()[:20]


def user_paths(username):
    base = os.path.join(USERS_DIR, user_dirname(username))
    return base, os.path.join(base, "ledger.json"), os.path.join(base, "vault.json")


def ensure_user_files(username):
    base, ledger, vault = user_paths(username)
    os.makedirs(base, exist_ok=True)
    for path, default in ((ledger, LEDGER_DEFAULT), (vault, VAULT_DEFAULT)):
        if not os.path.exists(path):
            atomic_write_json(path, default)
    return ledger, vault


def is_legacy_unmigrated():
    """旧版单用户数据是否还没被任何账号接手。"""
    return os.path.exists(LEGACY_LEDGER) and not os.path.exists(LEGACY_LEDGER + ".migrated")


def migrate_legacy(username):
    """第一个注册的账号继承旧版单用户数据。

    只迁移账本；旧版密码本文件改名为 vault.json.pre-multiuser 留档，
    不自动并入账号（避免把测试/未知主密码的密文塞给新账号，
    需要的话可以手动放回账号目录）。
    """
    if not is_legacy_unmigrated():
        return False
    ledger, _vault = ensure_user_files(username)
    try:
        old_ledger = read_json(LEGACY_LEDGER, None)
        if isinstance(old_ledger, dict) and not old_ledger.get("__empty__"):
            atomic_write_json(ledger, old_ledger)
        os.replace(LEGACY_LEDGER, LEGACY_LEDGER + ".migrated")
        if os.path.exists(LEGACY_VAULT):
            os.replace(LEGACY_VAULT, LEGACY_VAULT + ".pre-multiuser")
        return True
    except Exception as e:
        sys.stdout.write("迁移旧数据失败：%s\n" % e)
        return False


# ---------------------------------------------------------------- 定时 CSV 备份
BACKUP_DIR_DEFAULT = os.path.join(DATA_DIR, "backups")
BACKUP_KEEP_DAYS = 90


def backup_conf_path(username):
    base, _l, _v = user_paths(username)
    return os.path.join(base, "backup.json")


def load_backup_config(username):
    """每个账号一份备份配置；缺省关闭，默认备份到 data/backups。"""
    cfg = read_json(backup_conf_path(username), {})
    if not isinstance(cfg, dict):
        cfg = {}
    cfg["enabled"] = bool(cfg.get("enabled"))
    cfg["dir"] = str(cfg.get("dir") or "")
    try:
        cfg["hour"] = max(0, min(23, int(cfg.get("hour", 3))))
    except Exception:
        cfg["hour"] = 3
    cfg["lastRun"] = str(cfg.get("lastRun") or "")
    cfg["lastResult"] = str(cfg.get("lastResult") or "")
    cfg["lastPath"] = str(cfg.get("lastPath") or "")
    return cfg


def save_backup_config(username, cfg):
    atomic_write_json(backup_conf_path(username), cfg)


def _num2(value):
    try:
        return ("%.2f" % float(value or 0))
    except Exception:
        return "0.00"


def _csv_cell(value):
    text = "" if value is None else str(value)
    if any(ch in text for ch in '",\r\n'):
        text = '"' + text.replace('"', '""') + '"'
    return text


def _csv(rows):
    """带 BOM，Excel 双击打开不乱码。"""
    return "\ufeff" + "\r\n".join(",".join(_csv_cell(c) for c in row) for row in rows) + "\r\n"


def ledger_to_csv_files(state):
    """把账本状态拆成几份 CSV（明文），方便直接用 Excel 看/二次处理。"""
    state = state if isinstance(state, dict) else {}
    files = {}

    expenses = state.get("expenses") or []
    rows = [["日期", "金额", "分类", "备注", "记录时间"]]
    for item in sorted(expenses, key=lambda x: (str(x.get("date") or ""), str(x.get("createdAt") or ""))):
        rows.append([item.get("date", ""), _num2(item.get("amount")), item.get("category", "其他"),
                     item.get("note", ""), item.get("createdAt", "")])
    files["支出.csv"] = _csv(rows)

    summaries = state.get("monthlySummaries") or []
    rows = [["月份", "总收入", "固定支出", "弹性支出", "结余"]]
    for item in sorted(summaries, key=lambda x: str(x.get("month") or "")):
        try:
            income = float(item.get("income") or 0)
            fixed = float(item.get("fixed") or 0)
            flexible = float(item.get("flexible") or 0)
        except Exception:
            income = fixed = flexible = 0.0
        rows.append([item.get("month", ""), _num2(income), _num2(fixed), _num2(flexible),
                     _num2(income - fixed - flexible)])
    files["月度总结.csv"] = _csv(rows)

    life = state.get("life") if isinstance(state.get("life"), dict) else {}
    banks = life.get("banks") if isinstance(life.get("banks"), list) else []
    rows = [["银行账户", "存款金额"]]
    total = 0.0
    for bank in banks:
        try:
            amount = float(bank.get("amount") or 0)
        except Exception:
            amount = 0.0
        total += amount
        rows.append([bank.get("name", ""), _num2(amount)])
    rows.append(["生活存款总数", _num2(total)])
    files["生活存款.csv"] = _csv(rows)

    # 1.4.0 多笔贷款：优先 loans 数组，兼容旧版单笔 loan
    loans = life.get("loans") if isinstance(life.get("loans"), list) else []
    if not loans and isinstance(life.get("loan"), dict) and life.get("loan"):
        loans = [life.get("loan")]
    rows = [["贷款名称", "贷款总额", "每月待还", "总期数", "已还期数", "总计待还（含息）", "剩余待还"]]
    sum_total = sum_monthly = sum_repay = sum_remaining = 0.0
    for loan in loans:
        if not isinstance(loan, dict):
            continue
        try:
            loan_total = float(loan.get("total") or 0)
            monthly = float(loan.get("monthly") or 0)
            months = int(float(loan.get("months") or 0))
            paid = int(float(loan.get("paidMonths") or 0))
        except Exception:
            loan_total = monthly = 0.0
            months = paid = 0
        months = max(0, months)
        paid = max(0, min(paid, months))
        repay_total = monthly * months
        remaining = monthly * max(0, months - paid)
        sum_total += loan_total
        sum_monthly += monthly
        sum_repay += repay_total
        sum_remaining += remaining
        rows.append([loan.get("name", ""), _num2(loan_total), _num2(monthly), str(months),
                     str(paid), _num2(repay_total), _num2(remaining)])
    rows.append(["合计", _num2(sum_total), _num2(sum_monthly), "", "", _num2(sum_repay), _num2(sum_remaining)])
    files["生活贷款.csv"] = _csv(rows)
    return files


def prune_old_backups(root, keep_days=BACKUP_KEEP_DAYS):
    """只清理本应用自己生成的日期目录，其余文件一律不碰。"""
    try:
        names = os.listdir(root)
    except Exception:
        return
    cutoff = time.time() - keep_days * 86400
    for name in names:
        path = os.path.join(root, name)
        if not os.path.isdir(path):
            continue
        if len(name) != 10 or name[4] != "-" or name[7] != "-":
            continue
        try:
            if os.path.getmtime(path) < cutoff:
                shutil.rmtree(path, ignore_errors=True)
        except Exception:
            pass


def run_backup(username, cfg=None):
    """把该账号的账本写成 CSV 落到备份目录；返回执行结果。"""
    cfg = cfg or load_backup_config(username)
    target = (cfg.get("dir") or "").strip() or BACKUP_DIR_DEFAULT
    try:
        if not os.path.isabs(target):
            raise ValueError("备份目录需要填绝对路径")
        safe_name = "".join(ch for ch in str(username) if ch not in "\\/:*?\"<>|").strip(".") or "account"
        root = os.path.join(target, "打工人小账本", safe_name)
        os.makedirs(root, exist_ok=True)
        day = datetime.now().strftime("%Y-%m-%d")
        folder = os.path.join(root, day)
        os.makedirs(folder, exist_ok=True)

        _ledger, _vault = ensure_user_files(username)
        raw = read_json(_ledger, {})
        # 落盘格式是 {savedAt, state}；兼容早期直接存 state 的情况
        state = raw.get("state") if isinstance(raw, dict) and isinstance(raw.get("state"), dict) else raw
        if not isinstance(state, dict) or state.get("__empty__"):
            state = {}
        files = ledger_to_csv_files(state)
        for name, text in files.items():
            with open(os.path.join(folder, name), "w", encoding="utf-8", newline="") as f:
                f.write(text)
        with open(os.path.join(folder, "全部数据.json"), "w", encoding="utf-8") as f:
            json.dump(state, f, ensure_ascii=False, indent=2)

        prune_old_backups(root)
        cfg["lastRun"] = now_iso()
        cfg["lastResult"] = "成功"
        cfg["lastPath"] = folder
        save_backup_config(username, cfg)
        return {"ok": True, "path": folder, "files": sorted(list(files.keys()) + ["全部数据.json"]),
                "lastRun": cfg["lastRun"]}
    except Exception as e:
        cfg["lastRun"] = now_iso()
        cfg["lastResult"] = "失败：%s" % e
        save_backup_config(username, cfg)
        return {"ok": False, "message": str(e), "lastRun": cfg["lastRun"]}


def sweep_backups():
    """每分钟检查一次：到点且今天还没备份过 → 备份。"""
    registry = load_registry()
    now = datetime.now()
    for record in registry.get("users", {}).values():
        name = record.get("username")
        if not name:
            continue
        cfg = load_backup_config(name)
        if not cfg.get("enabled"):
            continue
        if now.hour < cfg.get("hour", 3):
            continue
        if str(cfg.get("lastRun") or "").startswith(now.strftime("%Y-%m-%d")):
            continue
        result = run_backup(name, cfg)
        sys.stdout.write("[%s] 定时备份 %s -> %s\n" % (now.strftime("%H:%M:%S"), name,
                                                   result.get("lastPath") or result.get("message")))


def backup_loop():
    while True:
        try:
            sweep_backups()
        except Exception as e:
            sys.stdout.write("定时备份异常：%s\n" % e)
        time.sleep(120)


def new_session(username):
    token = secrets.token_urlsafe(32)
    now = time.time()
    _sessions[token] = {"user": username, "expires": now + SESSION_TTL, "last": now}
    save_sessions()
    return token


def save_sessions():
    """会话落盘：服务重启（升级应用）后手机不用重新登录。

    顺带清掉过期令牌（此前只在被访问时才删，长期运行会越攒越多），
    并用写锁串行化落盘，避免多线程同时写同一个 .tmp 文件。
    """
    try:
        now = time.time()
        with _write_lock:
            for tok in [t for t, info in list(_sessions.items()) if info.get("expires", 0) <= now]:
                _sessions.pop(tok, None)
            data = {tok: info for tok, info in list(_sessions.items()) if info.get("expires", 0) > now}
            atomic_write_json(SESSIONS_FILE, data)
    except Exception:
        pass


def load_sessions():
    data = read_json(SESSIONS_FILE, {})
    if not isinstance(data, dict):
        return
    now = time.time()
    for tok, info in data.items():
        if isinstance(info, dict) and info.get("expires", 0) > now and info.get("user"):
            _sessions[tok] = {"user": info["user"], "expires": info["expires"], "last": now}


def session_user(token):
    if not token:
        return None
    info = _sessions.get(token)
    if not info:
        return None
    if info["expires"] < time.time():
        _sessions.pop(token, None)
        return None
    info["last"] = time.time()
    return info["user"]


# ---------------------------------------------------------------- HTTP
class Handler(SimpleHTTPRequestHandler):
    server_version = "WorkerLedger/" + APP_VERSION
    protocol_version = "HTTP/1.1"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=BASE_DIR, **kwargs)

    def log_message(self, fmt, *args):
        msg = fmt % args
        if "/api/" in msg:
            sys.stdout.write("[%s] %s\n" % (datetime.now().strftime("%H:%M:%S"), msg))

    # ---------- 响应helper
    def _send_json(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length <= 0 or length > 12 * 1024 * 1024:
            return None
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return None

    def _token(self):
        tok = self.headers.get("X-Auth-Token") or ""
        if not tok:
            auth = self.headers.get("Authorization") or ""
            if auth.lower().startswith("bearer "):
                tok = auth[7:].strip()
        return tok.strip()

    def _require_user(self):
        user = session_user(self._token())
        if not user:
            self._send_json(401, {"error": "unauthorized", "message": "登录状态已失效，请重新登录"})
            return None
        return user

    # ---------- GET
    def do_GET(self):
        path = urlparse(self.path).path

        if path == "/api/ping":
            users = load_registry()["users"]
            return self._send_json(200, {
                "ok": True, "version": APP_VERSION, "time": now_iso(),
                "hasUsers": bool(users), "userCount": len(users),
                "multiUser": True,
            })

        if path == "/api/me":
            user = self._require_user()
            if not user:
                return None
            ledger, vault = ensure_user_files(user)
            return self._send_json(200, {"username": user, "version": APP_VERSION,
                                         "hasLedger": os.path.getsize(ledger) > 0,
                                         "hasVault": os.path.getsize(vault) > 0})

        if path == "/api/ledger":
            user = self._require_user()
            if not user:
                return None
            ledger, _ = ensure_user_files(user)
            return self._send_json(200, read_json(ledger, LEDGER_DEFAULT))

        if path == "/api/vault":
            user = self._require_user()
            if not user:
                return None
            _, vault = ensure_user_files(user)
            return self._send_json(200, read_json(vault, VAULT_DEFAULT))

        if path == "/api/backup":
            user = self._require_user()
            if not user:
                return None
            cfg = load_backup_config(user)
            return self._send_json(200, {
                "enabled": cfg["enabled"], "dir": cfg["dir"], "hour": cfg["hour"],
                "lastRun": cfg["lastRun"], "lastResult": cfg["lastResult"], "lastPath": cfg["lastPath"],
                "defaultDir": BACKUP_DIR_DEFAULT, "keepDays": BACKUP_KEEP_DAYS,
                "dataDir": os.path.join(USERS_DIR, user_dirname(user)),
            })

        if path in ("/", "/index.html"):
            return self._send_index()

        if path in STATIC_FILES:
            return self._send_static(*STATIC_FILES[path])

        return self._send_json(404, {"error": "not found"})

    def do_HEAD(self):
        """HEAD 只对首页与图标白名单返回头，其余一律 405：
        SimpleHTTPRequestHandler 默认的 do_HEAD 会按目录真实文件回头，
        相当于把包内文件名（server.py 等）暴露出去。"""
        path = urlparse(self.path).path
        if path in ("/", "/index.html") or path in STATIC_FILES:
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8" if path in ("/", "/index.html") else STATIC_FILES[path][1])
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(405)
        self.send_header("Allow", "GET, POST")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _send_static(self, name, ctype):
        target = os.path.join(BASE_DIR, name)
        try:
            with open(target, "rb") as f:
                body = f.read()
        except Exception:
            return self._send_json(404, {"error": "not found"})
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        # 图标很少变，缓存一天，减少手机端重复请求
        self.send_header("Cache-Control", "public, max-age=86400")
        self.end_headers()
        self.wfile.write(body)

    def _send_index(self):
        try:
            with open(INDEX_FILE, "rb") as f:
                body = f.read()
        except Exception as e:
            return self._send_json(500, {"error": "index.html 读取失败: %s" % e})
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(body)

    # ---------- POST
    def do_POST(self):
        path = urlparse(self.path).path

        if path == "/api/register":
            return self._register()
        if path == "/api/login":
            return self._login()
        if path == "/api/logout":
            tok = self._token()
            _sessions.pop(tok, None)
            save_sessions()
            return self._send_json(200, {"ok": True})

        if path == "/api/ledger":
            user = self._require_user()
            if not user:
                return None
            obj = self._read_body()
            if obj is None or not isinstance(obj, dict):
                return self._send_json(400, {"error": "invalid body"})
            ledger, _ = ensure_user_files(user)
            with _write_lock:
                atomic_write_json(ledger, obj)
            return self._send_json(200, {"ok": True, "savedAt": now_iso()})

        if path == "/api/vault":
            user = self._require_user()
            if not user:
                return None
            obj = self._read_body()
            if obj is None or not isinstance(obj.get("rows"), list):
                return self._send_json(400, {"error": "invalid body"})
            _, vault = ensure_user_files(user)
            incoming = obj["rows"]
            with _write_lock:
                # 已有密码本时不允许用新的盐覆盖（= 重复「创建密码本」会毁掉旧密文）
                # 允许：同一密码本的常规保存（盐不变）、以及显式清空（rows 为空）
                existing = read_json(vault, VAULT_DEFAULT)
                ex_rows = existing.get("rows") if isinstance(existing, dict) else []
                if not isinstance(ex_rows, list):
                    ex_rows = []
                if ex_rows and incoming:
                    ex_v = next((r for r in ex_rows if isinstance(r, dict) and r.get("id") == VAULT_ID), None)
                    in_v = next((r for r in incoming if isinstance(r, dict) and r.get("id") == VAULT_ID), None)
                    if ex_v is not None and (in_v is None or in_v.get("salt") != ex_v.get("salt")):
                        return self._send_json(409, {
                            "error": "vault_exists",
                            "message": "这个账号已经有密码本了，请直接输入密码解锁",
                        })
                atomic_write_json(vault, obj)
            return self._send_json(200, {"ok": True, "savedAt": now_iso()})

        if path == "/api/password":
            return self._change_password()

        if path == "/api/verify-password":
            return self._verify_password()

        if path == "/api/backup":
            return self._save_backup()

        if path == "/api/backup/run":
            user = self._require_user()
            if not user:
                return None
            result = run_backup(user)
            return self._send_json(200 if result.get("ok") else 400, result)

        if path == "/api/account/delete":
            return self._delete_account()

        return self._send_json(404, {"error": "not found"})

    # ---------- 账号接口
    def _credentials(self):
        body = self._read_body()
        if not isinstance(body, dict):
            return None, None
        username = str(body.get("username") or "").strip()
        password = str(body.get("password") or "")
        return username, password

    def _register(self):
        username, password = self._credentials()
        if username is None:
            return self._send_json(400, {"error": "invalid body", "message": "请求格式不正确"})
        if len(username) < MIN_USERNAME or len(username) > MAX_USERNAME:
            return self._send_json(400, {"error": "username", "message": "用户名长度需 %d~%d 个字符" % (MIN_USERNAME, MAX_USERNAME)})
        if any(ch in username for ch in "\r\n\t/\\"):
            return self._send_json(400, {"error": "username", "message": "用户名不能包含 / \\ 或换行"})
        if len(password) < MIN_PASSWORD:
            return self._send_json(400, {"error": "password", "message": "密码至少 %d 位" % MIN_PASSWORD})

        with _registry_lock:
            registry = load_registry()
            users = registry["users"]
            key = username.lower()
            if key in users:
                return self._send_json(409, {"error": "exists", "message": "这个用户名已经被注册了"})
            is_first = len(users) == 0
            users[key] = {
                "username": username,
                "password": hash_password(password),
                "createdAt": now_iso(),
            }
            save_registry(registry)

        ensure_user_files(username)
        migrated = False
        if is_first:
            migrated = migrate_legacy(username)

        token = new_session(username)
        return self._send_json(200, {"ok": True, "token": token, "username": username,
                                     "migrated": migrated, "version": APP_VERSION})

    def _login(self):
        username, password = self._credentials()
        if username is None:
            return self._send_json(400, {"error": "invalid body", "message": "请求格式不正确"})
        registry = load_registry()
        record = registry["users"].get(username.lower())
        if not record or not check_password(password, record.get("password", "")):
            time.sleep(0.4)  # 轻微延时，降低爆破速度
            return self._send_json(401, {"error": "auth", "message": "用户名或密码不正确"})
        ensure_user_files(record.get("username", username))
        token = new_session(record.get("username", username))
        return self._send_json(200, {"ok": True, "token": token,
                                     "username": record.get("username", username),
                                     "version": APP_VERSION})

    # ---------- 修改密码 / 注销账号
    def _verify_password(self):
        """只校验密码，不改任何东西；用于「清除数据」这类需要二次确认的动作。"""
        user = self._require_user()
        if not user:
            return None
        body = self._read_body()
        if not isinstance(body, dict):
            return self._send_json(400, {"error": "invalid body", "message": "请求格式不正确"})
        password = str(body.get("password") or "")
        record = load_registry()["users"].get(user.lower())
        if not record or not check_password(password, record.get("password", "")):
            time.sleep(0.3)
            return self._send_json(400, {"error": "auth", "message": "密码不正确"})
        return self._send_json(200, {"ok": True})

    def _save_backup(self):
        user = self._require_user()
        if not user:
            return None
        body = self._read_body()
        if not isinstance(body, dict):
            return self._send_json(400, {"error": "invalid body", "message": "请求格式不正确"})
        cfg = load_backup_config(user)
        cfg["enabled"] = bool(body.get("enabled"))
        target = str(body.get("dir") or "").strip()
        try:
            hour = max(0, min(23, int(body.get("hour", 3))))
        except Exception:
            hour = 3
        cfg["hour"] = hour
        if target:
            if not os.path.isabs(target):
                return self._send_json(400, {"error": "dir", "message": "备份目录请填绝对路径，例如 /vol1/@appshare/worker-ledger/backup"})
            try:
                os.makedirs(target, exist_ok=True)
                probe = os.path.join(target, ".wl-write-test")
                with open(probe, "w", encoding="utf-8") as f:
                    f.write("ok")
                os.remove(probe)
            except Exception as e:
                msg = ("这个目录不可写：%s。注意：飞牛「应用设置 → 可访问的文件」里授权的必须是这个目录本身"
                       "（授权了某个子文件夹就只能填那个子文件夹的完整路径，例如 /vol1/1000/Downloads/账本）。"
                       "也可改用共享目录路径。" % e)
                return self._send_json(400, {"error": "dir", "message": msg})
        cfg["dir"] = target
        save_backup_config(user, cfg)
        return self._send_json(200, {"ok": True, "enabled": cfg["enabled"], "dir": cfg["dir"],
                                     "hour": cfg["hour"], "defaultDir": BACKUP_DIR_DEFAULT})

    def _change_password(self):
        user = self._require_user()
        if not user:
            return None
        body = self._read_body()
        if not isinstance(body, dict):
            return self._send_json(400, {"error": "invalid body", "message": "请求格式不正确"})
        old_pw = str(body.get("oldPassword") or "")
        new_pw = str(body.get("newPassword") or "")
        if len(new_pw) < MIN_PASSWORD:
            return self._send_json(400, {"error": "password", "message": "新密码至少 %d 位" % MIN_PASSWORD})
        if old_pw == new_pw:
            return self._send_json(400, {"error": "password", "message": "新密码不能和原密码相同"})

        with _registry_lock:
            registry = load_registry()
            key = user.lower()
            record = registry["users"].get(key)
            if not record:
                return self._send_json(404, {"error": "no_user", "message": "账号不存在"})
            if not check_password(old_pw, record.get("password", "")):
                time.sleep(0.3)
                return self._send_json(400, {"error": "auth", "message": "原密码不正确"})
            record["password"] = hash_password(new_pw)
            record["passwordUpdatedAt"] = now_iso()
            registry["users"][key] = record
            save_registry(registry)

        # 改密后让其它设备的会话失效，只保留当前这台
        keep = self._token()
        for tok, info in list(_sessions.items()):
            if info.get("user") == user and tok != keep:
                _sessions.pop(tok, None)
        save_sessions()
        return self._send_json(200, {"ok": True, "message": "密码已更新"})

    def _delete_account(self):
        user = self._require_user()
        if not user:
            return None
        body = self._read_body()
        if not isinstance(body, dict):
            return self._send_json(400, {"error": "invalid body", "message": "请求格式不正确"})
        password = str(body.get("password") or "")

        with _registry_lock:
            registry = load_registry()
            key = user.lower()
            record = registry["users"].get(key)
            if not record:
                return self._send_json(404, {"error": "no_user", "message": "账号不存在"})
            if not check_password(password, record.get("password", "")):
                time.sleep(0.3)
                return self._send_json(400, {"error": "auth", "message": "密码不正确，无法注销"})
            registry["users"].pop(key, None)
            save_registry(registry)

        # 删数据目录（账本 + 密码本密文）+ 所有会话
        base, _ledger, _vault = user_paths(user)
        shutil.rmtree(base, ignore_errors=True)
        for tok, info in list(_sessions.items()):
            if info.get("user") == user:
                _sessions.pop(tok, None)
        save_sessions()
        return self._send_json(200, {"ok": True, "message": "账号已注销"})


class LedgerServer(ThreadingHTTPServer):
    """手机浏览器断开、刷新时会抛 ConnectionReset/BrokenPipe，
    这类噪音不写进日志，方便排查真正的问题。"""
    daemon_threads = True

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionResetError, BrokenPipeError, TimeoutError)):
            return
        super().handle_error(request, client_address)


def lan_ip():
    """获取本机在局域网中的 IP（不会真的联网，只是读本机网卡地址）。"""
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))  # 仅用于让系统选路由，不发包
        ip = s.getsockname()[0]
    except Exception:
        ip = "127.0.0.1"
    finally:
        s.close()
    return ip


def main():
    ensure_data()
    load_sessions()
    try:
        os.makedirs(BACKUP_DIR_DEFAULT, exist_ok=True)
    except Exception:
        pass
    threading.Thread(target=backup_loop, daemon=True).start()
    ip = lan_ip()
    users = load_registry()["users"]
    print("=" * 56)
    print("  局域网离线账本 已启动  v%s" % APP_VERSION)
    print("=" * 56)
    print("  本机访问：   http://localhost:%d" % PORT)
    print("  局域网访问： http://%s:%d" % (ip, PORT))
    print("  数据目录：   %s" % DATA_DIR)
    print("  默认备份：   %s" % BACKUP_DIR_DEFAULT)
    print("  已有账号：   %s" % ("、".join(u["username"] for u in users.values()) if users else "暂无（首个注册账号会继承旧版数据）"))
    print("-" * 56)
    print("  同一 WiFi/局域网下的手机、电脑打开上面的“局域网访问”地址即可")
    print("  每个账号拥有独立的账本与密码本，数据保存在本机，按 Ctrl+C 停止服务")
    print("=" * 56)
    try:
        server = LedgerServer(("0.0.0.0", PORT), Handler)
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n服务已停止。")
    except OSError as e:
        print("\n启动失败：%s" % e)
        print("如果端口 %d 被占用，可修改本文件中的 PORT 后重试。" % PORT)


if __name__ == "__main__":
    main()
