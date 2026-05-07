#!/usr/bin/env python3
"""
ShadowVault Server Panel - Single File MVP
Run on your own authorized Ubuntu/RDP server only.

Install:
  python3 -m venv venv
  source venv/bin/activate
  pip install fastapi uvicorn python-multipart itsdangerous passlib[bcrypt] psutil cryptography aiofiles jinja2
  python3 shadowvault_panel.py

Open:
  http://SERVER_IP:7000

Default users created on first run:
  ansh / ansh123      role: admin
  sulayer / sulayer$123 role: owner
"""

import os
import re
import shlex
import shutil
import socket
import sqlite3
import zipfile
import secrets
import hashlib
import asyncio
import subprocess
from pathlib import Path
from datetime import datetime, timedelta
from typing import Optional, Any

import psutil
import uvicorn
from cryptography.fernet import Fernet
from fastapi import FastAPI, Request, Form, UploadFile, File, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, RedirectResponse, FileResponse, PlainTextResponse, JSONResponse
from passlib.context import CryptContext
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired

# =========================
# CONFIG
# =========================

APP_NAME = "ShadowVault"
BASE_DIR = Path(os.environ.get("SHADOWVAULT_BASE", "/opt/shadowvault")).resolve()
DATA_DIR = BASE_DIR / "data"
WORKSPACE_DIR = BASE_DIR / "workspace"
LOG_DIR = BASE_DIR / "logs"
APP_LOG_DIR = LOG_DIR / "apps"
DB_PATH = DATA_DIR / "shadowvault.db"
KEY_PATH = DATA_DIR / "secret.key"
HOST = os.environ.get("SHADOWVAULT_HOST", "0.0.0.0")
PORT = int(os.environ.get("SHADOWVAULT_PORT", "7000"))
COOKIE_NAME = "shadowvault_session"
SESSION_MAX_AGE_SECONDS = 60 * 60 * 6
SERVER_SECRET = os.environ.get("SHADOWVAULT_SECRET", None)

for p in [DATA_DIR, WORKSPACE_DIR, LOG_DIR, APP_LOG_DIR]:
    p.mkdir(parents=True, exist_ok=True)

if not SERVER_SECRET:
    secret_file = DATA_DIR / "server.secret"
    if secret_file.exists():
        SERVER_SECRET = secret_file.read_text().strip()
    else:
        SERVER_SECRET = secrets.token_urlsafe(48)
        secret_file.write_text(SERVER_SECRET)
        os.chmod(secret_file, 0o600)

if not KEY_PATH.exists():
    KEY_PATH.write_bytes(Fernet.generate_key())
    os.chmod(KEY_PATH, 0o600)

FERNET = Fernet(KEY_PATH.read_bytes())
PWD_CONTEXT = CryptContext(schemes=["bcrypt"], deprecated="auto")
SIGNER = URLSafeTimedSerializer(SERVER_SECRET)

app = FastAPI(title="ShadowVault Server Panel")

BOOT_TIME = datetime.fromtimestamp(psutil.boot_time())
LOGIN_BLOCKS: dict[str, dict[str, Any]] = {}
PROCESS_CACHE: dict[int, subprocess.Popen] = {}

# =========================
# DATABASE
# =========================

def now() -> str:
    return datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")

def db() -> sqlite3.Connection:
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con

def init_db() -> None:
    with db() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('owner','admin','viewer')),
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL,
            last_login TEXT
        );

        CREATE TABLE IF NOT EXISTS sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            token_hash TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS apps (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            folder TEXT NOT NULL,
            entry_file TEXT NOT NULL,
            port INTEGER NOT NULL UNIQUE,
            pid INTEGER,
            status TEXT NOT NULL DEFAULT 'stopped',
            created_by INTEGER,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS vaults (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            description TEXT,
            owner_id INTEGER NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS vault_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            vault_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            key_name TEXT,
            encrypted_secret TEXT NOT NULL,
            notes TEXT,
            tags TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS activity_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            username TEXT,
            ip_address TEXT,
            action TEXT NOT NULL,
            details TEXT,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT
        );
        """)
        count = con.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]
        if count == 0:
            con.execute(
                "INSERT INTO users(username,password_hash,role,is_active,created_at) VALUES(?,?,?,?,?)",
                ("ansh", PWD_CONTEXT.hash("ansh123"), "admin", 1, now()),
            )
            con.execute(
                "INSERT INTO users(username,password_hash,role,is_active,created_at) VALUES(?,?,?,?,?)",
                ("sulayer", PWD_CONTEXT.hash("sulayer$123"), "owner", 1, now()),
            )
            con.execute("INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)", ("theme", "green"))
            con.execute("INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)", ("panel_name", APP_NAME))
            con.commit()

init_db()

# =========================
# HELPERS
# =========================

def client_ip(request: Request) -> str:
    fwd = request.headers.get("x-forwarded-for")
    if fwd:
        return fwd.split(",")[0].strip()
    return request.client.host if request.client else "unknown"

def log_action(user: Optional[sqlite3.Row], action: str, details: str = "", ip: str = "") -> None:
    try:
        with db() as con:
            con.execute(
                "INSERT INTO activity_logs(user_id,username,ip_address,action,details,created_at) VALUES(?,?,?,?,?,?)",
                (
                    user["id"] if user else None,
                    user["username"] if user else "guest",
                    ip,
                    action,
                    details[:1000],
                    now(),
                ),
            )
            con.commit()
    except Exception:
        pass

def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()

def create_session(user_id: int) -> str:
    raw = secrets.token_urlsafe(40)
    signed = SIGNER.dumps(raw)
    expires = datetime.utcnow() + timedelta(seconds=SESSION_MAX_AGE_SECONDS)
    with db() as con:
        con.execute(
            "INSERT INTO sessions(user_id,token_hash,expires_at,created_at) VALUES(?,?,?,?)",
            (user_id, token_hash(raw), expires.strftime("%Y-%m-%d %H:%M:%S"), now()),
        )
        con.commit()
    return signed

def destroy_session(signed_token: Optional[str]) -> None:
    if not signed_token:
        return
    try:
        raw = SIGNER.loads(signed_token, max_age=SESSION_MAX_AGE_SECONDS)
    except Exception:
        return
    with db() as con:
        con.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash(raw),))
        con.commit()

def get_user_from_cookie(request: Request) -> Optional[sqlite3.Row]:
    signed_token = request.cookies.get(COOKIE_NAME)
    if not signed_token:
        return None
    try:
        raw = SIGNER.loads(signed_token, max_age=SESSION_MAX_AGE_SECONDS)
    except (BadSignature, SignatureExpired):
        return None
    h = token_hash(raw)
    with db() as con:
        row = con.execute(
            """
            SELECT users.* FROM sessions
            JOIN users ON users.id=sessions.user_id
            WHERE sessions.token_hash=? AND sessions.expires_at > ? AND users.is_active=1
            """,
            (h, now()),
        ).fetchone()
    return row

def require_user(request: Request, roles: Optional[list[str]] = None):
    user = get_user_from_cookie(request)
    if not user:
        return None
    if roles and user["role"] not in roles:
        return None
    return user

def redirect(url: str = "/") -> RedirectResponse:
    return RedirectResponse(url, status_code=302)

def flash_redirect(url: str, msg: str = "") -> RedirectResponse:
    sep = "&" if "?" in url else "?"
    return RedirectResponse(f"{url}{sep}msg={msg}", status_code=302)

def workspace_path(rel: str = "") -> Path:
    rel = rel or ""
    rel = rel.lstrip("/")
    target = (WORKSPACE_DIR / rel).resolve()
    if not str(target).startswith(str(WORKSPACE_DIR)):
        raise ValueError("Access denied: path outside workspace")
    return target

def safe_app_name(name: str) -> str:
    name = re.sub(r"[^a-zA-Z0-9_-]+", "-", name.strip()).strip("-")
    return name[:50] or "app"

def is_safe_text_file(path: Path) -> bool:
    return path.suffix.lower() in {".py", ".js", ".html", ".css", ".json", ".txt", ".env", ".md", ".yml", ".yaml", ".sh", ".log", ".ini", ".cfg"}

def get_local_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"

def fmt_bytes(num: float) -> str:
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if num < 1024:
            return f"{num:.1f} {unit}"
        num /= 1024
    return f"{num:.1f} PB"

def count_files() -> int:
    try:
        return sum(1 for p in WORKSPACE_DIR.rglob("*") if p.is_file())
    except Exception:
        return 0

def running_app_count() -> int:
    with db() as con:
        rows = con.execute("SELECT pid FROM apps WHERE status='running' AND pid IS NOT NULL").fetchall()
    count = 0
    for r in rows:
        if r["pid"] and psutil.pid_exists(int(r["pid"])):
            count += 1
    return count

def clean_old_sessions() -> None:
    with db() as con:
        con.execute("DELETE FROM sessions WHERE expires_at <= ?", (now(),))
        con.commit()

def check_login_block(ip: str) -> Optional[int]:
    state = LOGIN_BLOCKS.get(ip)
    if not state:
        return None
    until = state.get("blocked_until")
    if until and datetime.utcnow() < until:
        return int((until - datetime.utcnow()).total_seconds())
    if until and datetime.utcnow() >= until:
        LOGIN_BLOCKS.pop(ip, None)
    return None

def register_bad_login(ip: str) -> None:
    state = LOGIN_BLOCKS.setdefault(ip, {"count": 0, "blocked_until": None})
    state["count"] += 1
    if state["count"] >= 5:
        state["blocked_until"] = datetime.utcnow() + timedelta(minutes=2)
        state["count"] = 0

def reset_bad_login(ip: str) -> None:
    LOGIN_BLOCKS.pop(ip, None)

# =========================
# HTML / CSS / JS
# =========================

CSS = """
:root{
  --bg:#050505; --panel:rgba(10,20,18,.74); --panel2:rgba(5,12,12,.92);
  --green:#00ff88; --cyan:#00eaff; --red:#ff3355; --purple:#9d4edd;
  --text:#e9fff6; --muted:#7fb0a0; --line:rgba(0,255,136,.25);
}
*{box-sizing:border-box} html,body{margin:0;height:100%;font-family:Inter,Segoe UI,Arial,sans-serif;background:var(--bg);color:var(--text)}
a{color:inherit;text-decoration:none}.mono{font-family:"JetBrains Mono","Fira Code",Consolas,monospace}
body:before{content:"";position:fixed;inset:0;background:
 radial-gradient(circle at 20% 10%,rgba(0,255,136,.10),transparent 30%),
 radial-gradient(circle at 80% 20%,rgba(0,234,255,.08),transparent 35%),
 linear-gradient(180deg,transparent,rgba(0,0,0,.75));pointer-events:none;z-index:-2}
body:after{content:"";position:fixed;inset:0;background:repeating-linear-gradient(0deg,rgba(255,255,255,.025) 0,rgba(255,255,255,.025) 1px,transparent 1px,transparent 4px);mix-blend-mode:screen;opacity:.35;pointer-events:none;z-index:50}
.login-page{min-height:100vh;overflow:hidden;display:grid;place-items:center}
#matrix{position:fixed;inset:0;z-index:-1;opacity:.65}
.login-card{width:min(440px,92vw);padding:34px;border:1px solid var(--line);border-radius:28px;background:linear-gradient(180deg,rgba(0,255,136,.08),rgba(0,20,20,.74));box-shadow:0 0 50px rgba(0,255,136,.13),inset 0 0 40px rgba(0,234,255,.04);backdrop-filter:blur(15px);position:relative;overflow:hidden}
.login-card:before,.card:before{content:"";position:absolute;inset:-2px;background:linear-gradient(120deg,transparent,var(--green),var(--cyan),transparent);opacity:.35;z-index:-1;animation:spin 6s linear infinite}
.login-card h1{font-size:36px;letter-spacing:2px;margin:0}.glitch{text-shadow:2px 0 var(--cyan),-2px 0 var(--green);animation:glitch 2.5s infinite}
.subtitle{color:var(--muted);margin:8px 0 24px}
.field{margin:14px 0}.field label{display:block;color:var(--muted);font-size:13px;margin-bottom:8px}.input{width:100%;background:rgba(0,0,0,.55);border:1px solid var(--line);border-radius:14px;color:var(--text);padding:14px 15px;outline:none;box-shadow:inset 0 0 20px rgba(0,255,136,.03)}
.input:focus{border-color:var(--green);box-shadow:0 0 20px rgba(0,255,136,.13)}
.btn{border:1px solid var(--line);background:linear-gradient(90deg,rgba(0,255,136,.22),rgba(0,234,255,.12));color:var(--text);border-radius:14px;padding:12px 16px;cursor:pointer;transition:.2s;display:inline-flex;gap:8px;align-items:center;justify-content:center;font-weight:700}
.btn:hover{transform:translateY(-1px);box-shadow:0 0 25px rgba(0,255,136,.18);border-color:var(--green)}
.btn.danger{border-color:rgba(255,51,85,.5);background:rgba(255,51,85,.12)}.btn.small{padding:8px 10px;border-radius:10px;font-size:13px}.btn.full{width:100%}
.error{padding:11px 13px;border:1px solid rgba(255,51,85,.4);background:rgba(255,51,85,.1);border-radius:12px;margin-bottom:12px;color:#ffd4dc}.msg{padding:11px 13px;border:1px solid var(--line);background:rgba(0,255,136,.08);border-radius:12px;margin-bottom:12px;color:#caffea}
.shell{display:grid;grid-template-columns:270px 1fr;min-height:100vh}.sidebar{position:sticky;top:0;height:100vh;padding:20px;background:rgba(0,0,0,.75);border-right:1px solid var(--line);backdrop-filter:blur(12px)}
.brand{font-size:24px;font-weight:900;letter-spacing:1px;margin:8px 0 30px}.nav a{display:flex;gap:10px;align-items:center;padding:12px 14px;border-radius:14px;color:#b9dccc;margin:7px 0}.nav a:hover,.nav a.active{background:rgba(0,255,136,.09);color:var(--green);box-shadow:inset 0 0 20px rgba(0,255,136,.04)}
.main{padding:24px 30px}.topbar{display:flex;justify-content:space-between;gap:15px;align-items:center;margin-bottom:22px}.pill{display:inline-flex;gap:8px;align-items:center;padding:8px 11px;border:1px solid var(--line);border-radius:999px;background:rgba(0,0,0,.25);color:#caffea}.dot{width:9px;height:9px;border-radius:50%;background:var(--green);box-shadow:0 0 14px var(--green)}
.grid{display:grid;grid-template-columns:repeat(4,minmax(180px,1fr));gap:16px}.grid2{display:grid;grid-template-columns:1.2fr .8fr;gap:16px}.card{position:relative;overflow:hidden;background:var(--panel);border:1px solid var(--line);border-radius:24px;padding:18px;box-shadow:0 20px 70px rgba(0,0,0,.25);backdrop-filter:blur(12px)}.card:before{opacity:.12}
.card h3{margin:0 0 8px;font-size:14px;color:var(--muted);font-weight:600}.big{font-size:30px;font-weight:900;line-height:1.1}.bar{height:9px;background:rgba(255,255,255,.08);border-radius:999px;overflow:hidden;margin-top:12px}.fill{height:100%;width:0;background:linear-gradient(90deg,var(--green),var(--cyan));border-radius:999px;box-shadow:0 0 16px rgba(0,255,136,.5)}
.table{width:100%;border-collapse:collapse;overflow:hidden}.table th,.table td{padding:12px;border-bottom:1px solid rgba(0,255,136,.12);text-align:left}.table th{color:var(--muted);font-weight:600}.row-actions{display:flex;gap:8px;flex-wrap:wrap}.toolbar{display:flex;gap:10px;flex-wrap:wrap;margin:0 0 16px}
textarea.editor{min-height:420px;width:100%;background:#020605;color:#baffd9;border:1px solid var(--line);border-radius:16px;padding:16px;font-family:Consolas,monospace;line-height:1.45}
.terminal{background:#010403;border:1px solid var(--line);border-radius:20px;padding:16px;min-height:480px;box-shadow:inset 0 0 40px rgba(0,255,136,.05);font-family:Consolas,monospace;white-space:pre-wrap;color:#baffd9;overflow:auto}.terminal-input{display:flex;gap:10px;margin-top:12px}.terminal-input input{font-family:Consolas,monospace}
.badge{padding:5px 9px;border-radius:999px;background:rgba(0,255,136,.1);border:1px solid var(--line);color:var(--green);font-size:12px}.danger-text{color:var(--red)}.muted{color:var(--muted)}
.form-grid{display:grid;grid-template-columns:repeat(2,1fr);gap:14px}.span2{grid-column:span 2}.secret{filter:blur(4px);user-select:none}.code{background:#010403;border:1px solid var(--line);padding:12px;border-radius:12px;white-space:pre-wrap}
@keyframes spin{to{transform:rotate(360deg)}}@keyframes glitch{0%,100%{filter:none}50%{filter:hue-rotate(80deg) contrast(1.2)}}
@media(max-width:900px){.shell{grid-template-columns:1fr}.sidebar{height:auto;position:relative}.grid{grid-template-columns:1fr 1fr}.grid2,.form-grid{grid-template-columns:1fr}.span2{grid-column:auto}.main{padding:18px}}
@media(max-width:560px){.grid{grid-template-columns:1fr}.topbar{align-items:flex-start;flex-direction:column}}
"""

JS = """
function qs(s){return document.querySelector(s)}
async function copyText(t){await navigator.clipboard.writeText(t);toast('Copied')}
function toast(msg){let t=document.createElement('div');t.textContent=msg;t.style.cssText='position:fixed;right:18px;bottom:18px;padding:12px 15px;border:1px solid rgba(0,255,136,.35);background:#06110d;color:#caffea;border-radius:14px;z-index:1000;box-shadow:0 0 30px rgba(0,255,136,.12)';document.body.appendChild(t);setTimeout(()=>t.remove(),2200)}
async function refreshStats(){
  const el=qs('[data-stats]');
  if(!el)return;
  try{
    const r=await fetch('/api/stats'); const s=await r.json();
    for(const k of ['cpu','ram','disk']){
      let v=qs(`[data-${k}]`); if(v)v.textContent=s[k]+'%';
      let f=qs(`[data-${k}-fill]`); if(f)f.style.width=s[k]+'%';
    }
    let up=qs('[data-uptime]'); if(up)up.textContent=s.uptime;
    let net=qs('[data-net]'); if(net)net.textContent=s.net_sent+' / '+s.net_recv;
    let apps=qs('[data-running-apps]'); if(apps)apps.textContent=s.running_apps;
    let files=qs('[data-file-count]'); if(files)files.textContent=s.file_count;
  }catch(e){}
}
setInterval(refreshStats,2000); setTimeout(refreshStats,300);

function confirmDelete(name){return confirm('Delete '+name+' ? This cannot be undone.')}
"""

LOGIN_JS = """
const c=document.getElementById('matrix'),ctx=c.getContext('2d');
function resize(){c.width=innerWidth;c.height=innerHeight}resize();addEventListener('resize',resize);
const letters='01アカサタナハマヤラワ$#@/\\\\[]{}<>PYTHONSERVER';
let font=16,cols=Math.floor(c.width/font),drops=Array(cols).fill(1);
function draw(){
 ctx.fillStyle='rgba(0,0,0,.07)';ctx.fillRect(0,0,c.width,c.height);
 ctx.fillStyle='#00ff88';ctx.font=font+'px monospace';
 for(let i=0;i<drops.length;i++){
  let txt=letters[Math.floor(Math.random()*letters.length)];
  ctx.fillText(txt,i*font,drops[i]*font);
  if(drops[i]*font>c.height&&Math.random()>.975)drops[i]=0;
  drops[i]++;
 }
}
setInterval(draw,33);
function togglePass(){const p=document.getElementById('password');p.type=p.type==='password'?'text':'password'}
"""

def page(title: str, body: str, user: Optional[sqlite3.Row] = None, active: str = "") -> HTMLResponse:
    if user:
        nav = f"""
        <div class="shell">
          <aside class="sidebar">
            <div class="brand glitch mono">ShadowVault</div>
            <div class="pill"><span class="dot"></span>{user['username']} <span class="badge">{user['role']}</span></div>
            <div class="nav" style="margin-top:22px">
              <a class="{ 'active' if active=='dashboard' else ''}" href="/dashboard">⌁ Dashboard</a>
              <a class="{ 'active' if active=='files' else ''}" href="/files">⌁ Files</a>
              <a class="{ 'active' if active=='console' else ''}" href="/console">⌁ Console</a>
              <a class="{ 'active' if active=='apps' else ''}" href="/apps">⌁ Apps</a>
              <a class="{ 'active' if active=='vaults' else ''}" href="/vaults">⌁ Vaults</a>
              <a class="{ 'active' if active=='activity' else ''}" href="/activity">⌁ Activity</a>
              <a class="{ 'active' if active=='settings' else ''}" href="/settings">⌁ Settings</a>
              {f'<a class="{ "active" if active=="users" else ""}" href="/users">⌁ Users</a>' if user['role']=='owner' else ''}
              <a href="/logout">⌁ Logout</a>
            </div>
            <p class="muted mono" style="margin-top:30px;font-size:12px">Workspace<br>{WORKSPACE_DIR}</p>
          </aside>
          <main class="main">
            <div class="topbar"><div><h1 style="margin:0">{title}</h1><div class="muted mono">private authorized server control panel</div></div><div class="pill"><span class="dot"></span>ONLINE</div></div>
            {body}
          </main>
        </div>
        """
    else:
        nav = body
    return HTMLResponse(f"""<!doctype html>
<html>
<head>
  <meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
  <title>{title} · ShadowVault</title>
  <style>{CSS}</style>
</head>
<body>
{nav}
<script>{JS}</script>
</body>
</html>""")

# =========================
# AUTH ROUTES
# =========================

@app.get("/", response_class=HTMLResponse)
def login_page(request: Request, error: str = "", msg: str = ""):
    if get_user_from_cookie(request):
        return redirect("/dashboard")
    html = f"""
    <div class="login-page">
      <canvas id="matrix"></canvas>
      <form class="login-card" method="post" action="/login">
        <h1 class="glitch mono">ShadowVault</h1>
        <p class="subtitle mono">AUTH GATEWAY // SERVER PANEL</p>
        {f'<div class="error">{error}</div>' if error else ''}
        {f'<div class="msg">{msg}</div>' if msg else ''}
        <div class="field"><label>USERNAME</label><input class="input mono" name="username" autocomplete="username" required></div>
        <div class="field"><label>PASSWORD</label><input id="password" class="input mono" name="password" type="password" autocomplete="current-password" required></div>
        <button type="button" class="btn small" onclick="togglePass()">Show / Hide</button>
        <button class="btn full" style="margin-top:16px">ACCESS PANEL →</button>
        <p class="muted mono" style="font-size:12px;margin-top:18px">Default: ansh/ansh123 or sulayer/sulayer$123. Change passwords after first login.</p>
      </form>
    </div>
    <script>{LOGIN_JS}</script>
    """
    return page("Login", html)

@app.post("/login")
def login(request: Request, username: str = Form(...), password: str = Form(...)):
    ip = client_ip(request)
    blocked = check_login_block(ip)
    if blocked:
        return redirect(f"/?error=Too many wrong attempts. Try again in {blocked} seconds.")
    with db() as con:
        user = con.execute("SELECT * FROM users WHERE username=? AND is_active=1", (username.strip(),)).fetchone()
        if user and PWD_CONTEXT.verify(password, user["password_hash"]):
            reset_bad_login(ip)
            con.execute("UPDATE users SET last_login=? WHERE id=?", (now(), user["id"]))
            con.commit()
            token = create_session(user["id"])
            log_action(user, "login_success", "User logged in", ip)
            res = redirect("/dashboard")
            res.set_cookie(COOKIE_NAME, token, httponly=True, samesite="lax", max_age=SESSION_MAX_AGE_SECONDS)
            return res
    register_bad_login(ip)
    log_action(None, "login_failed", f"Failed username: {username[:50]}", ip)
    return redirect("/?error=Wrong username or password")

@app.get("/logout")
def logout(request: Request):
    user = get_user_from_cookie(request)
    log_action(user, "logout", "User logged out", client_ip(request))
    destroy_session(request.cookies.get(COOKIE_NAME))
    res = redirect("/?msg=Logged out")
    res.delete_cookie(COOKIE_NAME)
    return res

# =========================
# DASHBOARD
# =========================

@app.get("/api/stats")
def api_stats(request: Request):
    user = require_user(request)
    if not user:
        return JSONResponse({"error": "not authenticated"}, status_code=401)
    net = psutil.net_io_counters()
    uptime = datetime.utcnow() - BOOT_TIME
    hours = int(uptime.total_seconds() // 3600)
    mins = int((uptime.total_seconds() % 3600) // 60)
    return {
        "cpu": int(psutil.cpu_percent()),
        "ram": int(psutil.virtual_memory().percent),
        "disk": int(psutil.disk_usage("/").percent),
        "uptime": f"{hours}h {mins}m",
        "net_sent": fmt_bytes(net.bytes_sent),
        "net_recv": fmt_bytes(net.bytes_recv),
        "running_apps": running_app_count(),
        "file_count": count_files(),
    }

@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request):
    user = require_user(request)
    if not user:
        return redirect("/")
    with db() as con:
        vaults = con.execute("SELECT COUNT(*) AS c FROM vaults").fetchone()["c"] if user["role"] == "owner" else con.execute("SELECT COUNT(*) AS c FROM vaults WHERE owner_id=?", (user["id"],)).fetchone()["c"]
        logs = con.execute("SELECT * FROM activity_logs ORDER BY id DESC LIMIT 8").fetchall()
    hostname = socket.gethostname()
    ip = get_local_ip()
    body = f"""
    <div data-stats>
      <div class="grid">
        <div class="card"><h3>CPU</h3><div class="big mono" data-cpu>--%</div><div class="bar"><div class="fill" data-cpu-fill></div></div></div>
        <div class="card"><h3>RAM</h3><div class="big mono" data-ram>--%</div><div class="bar"><div class="fill" data-ram-fill></div></div></div>
        <div class="card"><h3>DISK</h3><div class="big mono" data-disk>--%</div><div class="bar"><div class="fill" data-disk-fill></div></div></div>
        <div class="card"><h3>UPTIME</h3><div class="big mono" data-uptime>--</div><div class="muted">Host: {hostname}<br>IP: {ip}</div></div>
      </div>
      <div class="grid" style="margin-top:16px">
        <div class="card"><h3>NETWORK SENT / RECV</h3><div class="big mono" data-net>--</div></div>
        <div class="card"><h3>RUNNING APPS</h3><div class="big mono" data-running-apps>{running_app_count()}</div></div>
        <div class="card"><h3>FILES</h3><div class="big mono" data-file-count>{count_files()}</div></div>
        <div class="card"><h3>VAULTS</h3><div class="big mono">{vaults}</div></div>
      </div>
    </div>
    <div class="grid2" style="margin-top:16px">
      <div class="card">
        <h2>Quick Actions</h2>
        <div class="toolbar">
          <a class="btn" href="/files">Open File Manager</a>
          <a class="btn" href="/console">Open Console</a>
          <a class="btn" href="/apps">Create Python App</a>
          <a class="btn" href="/vaults">Open Vault</a>
          <a class="btn" href="/activity">View Logs</a>
        </div>
      </div>
      <div class="card">
        <h2>Recent Activity</h2>
        <table class="table">
          <tbody>
          {''.join(f"<tr><td class='mono'>{l['created_at']}</td><td>{l['username']}</td><td>{l['action']}</td></tr>" for l in logs)}
          </tbody>
        </table>
      </div>
    </div>
    """
    return page("Dashboard", body, user, "dashboard")

# =========================
# FILE MANAGER
# =========================

@app.get("/files", response_class=HTMLResponse)
def files_page(request: Request, path: str = "", edit: str = "", msg: str = ""):
    user = require_user(request, ["owner", "admin", "viewer"])
    if not user:
        return redirect("/")
    try:
        current = workspace_path(path)
        current.mkdir(parents=True, exist_ok=True)
    except Exception as e:
        return page("Files", f"<div class='error'>{e}</div>", user, "files")

    editor_html = ""
    if edit:
        try:
            ep = workspace_path(edit)
            if not ep.is_file() or not is_safe_text_file(ep) or ep.stat().st_size > 2_000_000:
                raise ValueError("Only safe text files under 2MB can be edited")
            content = ep.read_text(errors="replace")
            editor_html = f"""
            <div class="card" style="margin-top:16px">
              <h2>Edit: <span class="mono">{edit}</span></h2>
              <form method="post" action="/files/save">
                <input type="hidden" name="path" value="{edit}">
                <textarea class="editor" name="content">{html_escape(content)}</textarea>
                <button class="btn">Save File</button>
              </form>
            </div>
            """
        except Exception as e:
            editor_html = f"<div class='error'>{e}</div>"

    items = []
    if current != WORKSPACE_DIR:
        parent = str(current.parent.relative_to(WORKSPACE_DIR))
        items.append(f"<tr><td>📁</td><td><a href='/files?path={parent}'>..</a></td><td>folder</td><td></td><td></td></tr>")
    for item in sorted(current.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
        rel = str(item.relative_to(WORKSPACE_DIR))
        size = "-" if item.is_dir() else fmt_bytes(item.stat().st_size)
        mod = datetime.fromtimestamp(item.stat().st_mtime).strftime("%Y-%m-%d %H:%M")
        if item.is_dir():
            name = f"📁 <a href='/files?path={rel}'>{item.name}</a>"
            actions = f"""
            <form method="post" action="/files/delete" onsubmit="return confirmDelete('{item.name}')"><input type="hidden" name="path" value="{rel}"><button class="btn small danger">Delete</button></form>
            """
        else:
            name = f"📄 {item.name}"
            edit_btn = f"<a class='btn small' href='/files?path={path}&edit={rel}'>Edit</a>" if is_safe_text_file(item) else ""
            actions = f"""
            <a class="btn small" href="/files/download?path={rel}">Download</a>
            {edit_btn}
            <form method="post" action="/files/delete" onsubmit="return confirmDelete('{item.name}')"><input type="hidden" name="path" value="{rel}"><button class="btn small danger">Delete</button></form>
            """
        items.append(f"<tr><td></td><td>{name}</td><td>{'folder' if item.is_dir() else item.suffix}</td><td>{size}</td><td>{mod}</td><td><div class='row-actions'>{actions}</div></td></tr>")

    body = f"""
    {f'<div class="msg">{msg}</div>' if msg else ''}
    <div class="card">
      <h2>Workspace File Manager</h2>
      <p class="muted mono">Current: /{path}</p>
      <div class="toolbar">
        <form method="post" action="/files/create-folder"><input type="hidden" name="current_path" value="{path}"><input class="input" name="name" placeholder="New folder"><button class="btn">Create Folder</button></form>
        <form method="post" action="/files/create-file"><input type="hidden" name="current_path" value="{path}"><input class="input" name="name" placeholder="new_file.py"><button class="btn">Create File</button></form>
        <form method="post" action="/files/upload" enctype="multipart/form-data"><input type="hidden" name="current_path" value="{path}"><input class="input" type="file" name="upload"><button class="btn">Upload</button></form>
      </div>
      <table class="table"><thead><tr><th></th><th>Name</th><th>Type</th><th>Size</th><th>Modified</th><th>Actions</th></tr></thead><tbody>{''.join(items)}</tbody></table>
    </div>
    {editor_html}
    """
    return page("Files", body, user, "files")

def html_escape(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")

@app.post("/files/upload")
async def files_upload(request: Request, current_path: str = Form(""), upload: UploadFile = File(...)):
    user = require_user(request, ["owner", "admin"])
    if not user:
        return redirect("/")
    try:
        dest_dir = workspace_path(current_path)
        dest_dir.mkdir(parents=True, exist_ok=True)
        safe_name = Path(upload.filename or "upload.bin").name
        dest = (dest_dir / safe_name).resolve()
        if not str(dest).startswith(str(WORKSPACE_DIR)):
            raise ValueError("Access denied")
        with dest.open("wb") as f:
            shutil.copyfileobj(upload.file, f)
        if dest.suffix.lower() == ".zip":
            extract_dir = dest_dir / dest.stem
            extract_dir.mkdir(exist_ok=True)
            with zipfile.ZipFile(dest, "r") as z:
                for member in z.namelist():
                    out = (extract_dir / member).resolve()
                    if not str(out).startswith(str(extract_dir.resolve())):
                        raise ValueError("Unsafe zip path")
                z.extractall(extract_dir)
        log_action(user, "file_upload", str(dest.relative_to(WORKSPACE_DIR)), client_ip(request))
        return flash_redirect(f"/files?path={current_path}", "Uploaded")
    except Exception as e:
        return flash_redirect(f"/files?path={current_path}", f"Upload error: {e}")

@app.post("/files/create-folder")
def create_folder(request: Request, current_path: str = Form(""), name: str = Form(...)):
    user = require_user(request, ["owner", "admin"])
    if not user:
        return redirect("/")
    try:
        safe = Path(name).name
        (workspace_path(current_path) / safe).mkdir(exist_ok=True)
        log_action(user, "file_create_folder", safe, client_ip(request))
    except Exception as e:
        return flash_redirect(f"/files?path={current_path}", f"Error: {e}")
    return flash_redirect(f"/files?path={current_path}", "Folder created")

@app.post("/files/create-file")
def create_file(request: Request, current_path: str = Form(""), name: str = Form(...)):
    user = require_user(request, ["owner", "admin"])
    if not user:
        return redirect("/")
    try:
        safe = Path(name).name
        p = workspace_path(current_path) / safe
        p.touch(exist_ok=False)
        log_action(user, "file_create", safe, client_ip(request))
    except Exception as e:
        return flash_redirect(f"/files?path={current_path}", f"Error: {e}")
    return flash_redirect(f"/files?path={current_path}", "File created")

@app.post("/files/save")
def save_file(request: Request, path: str = Form(...), content: str = Form(...)):
    user = require_user(request, ["owner", "admin"])
    if not user:
        return redirect("/")
    try:
        p = workspace_path(path)
        if not p.is_file() or not is_safe_text_file(p):
            raise ValueError("Not editable")
        p.write_text(content)
        log_action(user, "file_edit", path, client_ip(request))
    except Exception as e:
        return flash_redirect("/files", f"Save error: {e}")
    return flash_redirect(f"/files?edit={path}", "Saved")

@app.post("/files/delete")
def delete_file(request: Request, path: str = Form(...)):
    user = require_user(request, ["owner", "admin"])
    if not user:
        return redirect("/")
    try:
        p = workspace_path(path)
        if p == WORKSPACE_DIR:
            raise ValueError("Cannot delete workspace root")
        if p.is_dir():
            shutil.rmtree(p)
        else:
            p.unlink()
        log_action(user, "file_delete", path, client_ip(request))
    except Exception as e:
        return flash_redirect("/files", f"Delete error: {e}")
    return flash_redirect("/files", "Deleted")

@app.get("/files/download")
def download_file(request: Request, path: str):
    user = require_user(request, ["owner", "admin", "viewer"])
    if not user:
        return redirect("/")
    p = workspace_path(path)
    if not p.is_file():
        return PlainTextResponse("Not found", status_code=404)
    log_action(user, "file_download", path, client_ip(request))
    return FileResponse(p, filename=p.name)

# =========================
# CONSOLE
# =========================

SAFE_COMMANDS = {"ls", "pwd", "cat", "python3", "python", "pip", "pip3", "git", "mkdir", "touch", "rm", "cp", "mv", "find", "du", "df", "echo"}
DANGER_PATTERNS = ["rm -rf /", ":(){", "mkfs", "dd if=", "> /dev/sd", "chmod -R 777 /", "chown -R", "shutdown", "reboot", "halt", "poweroff"]

def command_allowed(user: sqlite3.Row, command: str) -> tuple[bool, str]:
    c = command.strip()
    if not c:
        return False, "Empty command"
    for bad in DANGER_PATTERNS:
        if bad in c:
            return False, f"Blocked dangerous pattern: {bad}"
    try:
        parts = shlex.split(c)
    except ValueError as e:
        return False, str(e)
    if not parts:
        return False, "Empty command"
    base = Path(parts[0]).name
    if user["role"] == "owner":
        return True, "ok"
    if base not in SAFE_COMMANDS:
        return False, f"Admin safe mode: '{base}' is not allowed"
    if base == "rm" and any(x in parts for x in ["-rf", "-fr", "-r"]):
        return False, "Recursive rm is blocked for admin"
    return True, "ok"

@app.get("/console", response_class=HTMLResponse)
def console_page(request: Request):
    user = require_user(request, ["owner", "admin"])
    if not user:
        return redirect("/")
    body = """
    <div class="card">
      <h2>Web Console</h2>
      <p class="muted mono">Commands run inside workspace. Owner has wider access but dangerous patterns are blocked.</p>
      <div id="term" class="terminal">ShadowVault terminal ready.\\n$ </div>
      <div class="terminal-input">
        <input id="cmd" class="input mono" placeholder="ls -la" autofocus>
        <button class="btn" onclick="runCmd()">Run</button>
      </div>
    </div>
    <script>
    let history=[],hi=0;
    async function runCmd(){
      const input=document.getElementById('cmd'), term=document.getElementById('term');
      const cmd=input.value.trim(); if(!cmd)return;
      history.push(cmd); hi=history.length;
      term.textContent += cmd + "\\n";
      input.value='';
      const form=new FormData(); form.append('command',cmd);
      const r=await fetch('/console/run',{method:'POST',body:form});
      const t=await r.text();
      term.textContent += t + "\\n$ ";
      term.scrollTop=term.scrollHeight;
    }
    document.getElementById('cmd').addEventListener('keydown',e=>{
      if(e.key==='Enter')runCmd();
      if(e.key==='ArrowUp'){hi=Math.max(0,hi-1);e.target.value=history[hi]||''}
      if(e.key==='ArrowDown'){hi=Math.min(history.length,hi+1);e.target.value=history[hi]||''}
    });
    </script>
    """
    return page("Console", body, user, "console")

@app.post("/console/run")
def console_run(request: Request, command: str = Form(...)):
    user = require_user(request, ["owner", "admin"])
    if not user:
        return PlainTextResponse("Not authenticated", status_code=401)
    allowed, reason = command_allowed(user, command)
    if not allowed:
        log_action(user, "command_blocked", f"{command} | {reason}", client_ip(request))
        return PlainTextResponse(f"[BLOCKED] {reason}")
    try:
        # Use shell for owner convenience but keep cwd locked to workspace and block dangerous patterns.
        result = subprocess.run(command, shell=True, cwd=WORKSPACE_DIR, capture_output=True, text=True, timeout=30)
        out = (result.stdout + result.stderr).strip()
        log_action(user, "command_executed", f"{command} | exit={result.returncode}", client_ip(request))
        return PlainTextResponse(out or f"[exit {result.returncode}]")
    except subprocess.TimeoutExpired:
        return PlainTextResponse("[TIMEOUT] Command exceeded 30 seconds")
    except Exception as e:
        return PlainTextResponse(f"[ERROR] {e}")

@app.websocket("/ws/console")
async def ws_console(websocket: WebSocket):
    await websocket.accept()
    await websocket.send_text("ShadowVault websocket console placeholder. Use /console for command execution.")
    await websocket.close()

# =========================
# APP HOSTING
# =========================

@app.get("/apps", response_class=HTMLResponse)
def apps_page(request: Request, msg: str = ""):
    user = require_user(request, ["owner", "admin"])
    if not user:
        return redirect("/")
    with db() as con:
        apps_rows = con.execute("SELECT apps.*, users.username AS creator FROM apps LEFT JOIN users ON users.id=apps.created_by ORDER BY id DESC").fetchall()
    rows = []
    for a in apps_rows:
        status = a["status"]
        if a["pid"] and psutil.pid_exists(int(a["pid"])):
            status = "running"
        elif status == "running":
            status = "crashed"
        rows.append(f"""
        <tr>
          <td>{a['name']}</td><td class="mono">{a['entry_file']}</td><td>{a['port']}</td><td><span class="badge">{status}</span></td><td>{a['creator'] or ''}</td>
          <td><div class="row-actions">
            <form method="post" action="/apps/start"><input type="hidden" name="app_id" value="{a['id']}"><button class="btn small">Start</button></form>
            <form method="post" action="/apps/stop"><input type="hidden" name="app_id" value="{a['id']}"><button class="btn small danger">Stop</button></form>
            <form method="post" action="/apps/restart"><input type="hidden" name="app_id" value="{a['id']}"><button class="btn small">Restart</button></form>
            <form method="post" action="/apps/install-requirements"><input type="hidden" name="app_id" value="{a['id']}"><button class="btn small">pip install</button></form>
            <a class="btn small" href="/apps/logs/{a['id']}">Logs</a>
            <a class="btn small" target="_blank" href="http://{get_local_ip()}:{a['port']}">Open</a>
            <form method="post" action="/apps/delete" onsubmit="return confirmDelete('{a['name']}')"><input type="hidden" name="app_id" value="{a['id']}"><button class="btn small danger">Delete</button></form>
          </div></td>
        </tr>
        """)
    body = f"""
    {f'<div class="msg">{msg}</div>' if msg else ''}
    <div class="grid2">
      <div class="card">
        <h2>Hosted Python Apps</h2>
        <table class="table"><thead><tr><th>Name</th><th>Entry</th><th>Port</th><th>Status</th><th>By</th><th>Actions</th></tr></thead><tbody>{''.join(rows)}</tbody></table>
      </div>
      <div class="card">
        <h2>Create App</h2>
        <form method="post" action="/apps/create" class="form-grid">
          <div><label>Name</label><input class="input" name="name" placeholder="my-api" required></div>
          <div><label>Port</label><input class="input" name="port" type="number" min="1024" max="65535" value="8000" required></div>
          <div><label>Entry File</label><input class="input" name="entry_file" value="app.py" required></div>
          <div><label>Template</label><select class="input" name="template"><option value="fastapi">FastAPI</option><option value="flask">Flask</option><option value="simple">Simple Script</option></select></div>
          <button class="btn span2">Create App</button>
        </form>
      </div>
    </div>
    """
    return page("Apps", body, user, "apps")

@app.post("/apps/create")
def apps_create(request: Request, name: str = Form(...), port: int = Form(...), entry_file: str = Form("app.py"), template: str = Form("fastapi")):
    user = require_user(request, ["owner", "admin"])
    if not user:
        return redirect("/")
    if port < 1024 or port > 65535:
        return flash_redirect("/apps", "Invalid port")
    app_name = safe_app_name(name)
    folder = WORKSPACE_DIR / "apps" / app_name
    folder.mkdir(parents=True, exist_ok=True)
    entry_file = Path(entry_file).name or "app.py"
    entry = folder / entry_file
    if not entry.exists():
        if template == "fastapi":
            entry.write_text(f"""from fastapi import FastAPI
app = FastAPI()

@app.get("/")
def home():
    return {{"app": "{app_name}", "status": "online"}}

# run by panel: uvicorn app:app --host 0.0.0.0 --port {port}
""")
            (folder / "requirements.txt").write_text("fastapi\nuvicorn\n")
        elif template == "flask":
            entry.write_text(f"""from flask import Flask
app = Flask(__name__)

@app.route("/")
def home():
    return {{"app": "{app_name}", "status": "online"}}

if __name__ == "__main__":
    app.run(host="0.0.0.0", port={port})
""")
            (folder / "requirements.txt").write_text("flask\n")
        else:
            entry.write_text('print("ShadowVault app started")\nimport time\nwhile True:\n    time.sleep(60)\n')
            (folder / "requirements.txt").write_text("")
    with db() as con:
        exists = con.execute("SELECT id FROM apps WHERE port=?", (port,)).fetchone()
        if exists:
            return flash_redirect("/apps", "Port already used by another app")
        con.execute(
            "INSERT INTO apps(name,folder,entry_file,port,pid,status,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)",
            (app_name, str(folder.relative_to(WORKSPACE_DIR)), entry_file, port, None, "stopped", user["id"], now(), now()),
        )
        con.commit()
    log_action(user, "app_create", f"{app_name}:{port}", client_ip(request))
    return flash_redirect("/apps", "App created")

def app_command(folder: Path, entry_file: str, port: int) -> list[str]:
    if (folder / "venv/bin/uvicorn").exists() and entry_file.endswith(".py"):
        content = (folder / entry_file).read_text(errors="ignore")
        if "FastAPI" in content or "fastapi" in content:
            module = Path(entry_file).stem
            return [str(folder / "venv/bin/uvicorn"), f"{module}:app", "--host", "0.0.0.0", "--port", str(port)]
    py = str(folder / "venv/bin/python") if (folder / "venv/bin/python").exists() else "python3"
    return [py, entry_file]

def start_app_by_id(user: sqlite3.Row, app_id: int, request: Request) -> str:
    with db() as con:
        a = con.execute("SELECT * FROM apps WHERE id=?", (app_id,)).fetchone()
    if not a:
        return "App not found"
    folder = workspace_path(a["folder"])
    if a["pid"] and psutil.pid_exists(int(a["pid"])):
        return "Already running"
    log_file = APP_LOG_DIR / f"{safe_app_name(a['name'])}.log"
    log_file.parent.mkdir(parents=True, exist_ok=True)
    lf = log_file.open("ab")
    cmd = app_command(folder, a["entry_file"], int(a["port"]))
    p = subprocess.Popen(cmd, cwd=folder, stdout=lf, stderr=lf)
    PROCESS_CACHE[p.pid] = p
    with db() as con:
        con.execute("UPDATE apps SET pid=?,status=?,updated_at=? WHERE id=?", (p.pid, "running", now(), app_id))
        con.commit()
    log_action(user, "app_start", f"{a['name']} pid={p.pid}", client_ip(request))
    return "Started"

@app.post("/apps/start")
def apps_start(request: Request, app_id: int = Form(...)):
    user = require_user(request, ["owner", "admin"])
    if not user:
        return redirect("/")
    msg = start_app_by_id(user, app_id, request)
    return flash_redirect("/apps", msg)

@app.post("/apps/stop")
def apps_stop(request: Request, app_id: int = Form(...)):
    user = require_user(request, ["owner", "admin"])
    if not user:
        return redirect("/")
    with db() as con:
        a = con.execute("SELECT * FROM apps WHERE id=?", (app_id,)).fetchone()
        if not a:
            return flash_redirect("/apps", "App not found")
        pid = a["pid"]
        if pid and psutil.pid_exists(int(pid)):
            try:
                psutil.Process(int(pid)).terminate()
            except Exception:
                pass
        con.execute("UPDATE apps SET pid=NULL,status='stopped',updated_at=? WHERE id=?", (now(), app_id))
        con.commit()
    log_action(user, "app_stop", a["name"], client_ip(request))
    return flash_redirect("/apps", "Stopped")

@app.post("/apps/restart")
def apps_restart(request: Request, app_id: int = Form(...)):
    apps_stop(request, app_id)
    user = require_user(request, ["owner", "admin"])
    msg = start_app_by_id(user, app_id, request) if user else "Not authenticated"
    return flash_redirect("/apps", "Restarted: " + msg)

@app.post("/apps/install-requirements")
def apps_install(request: Request, app_id: int = Form(...)):
    user = require_user(request, ["owner", "admin"])
    if not user:
        return redirect("/")
    with db() as con:
        a = con.execute("SELECT * FROM apps WHERE id=?", (app_id,)).fetchone()
    if not a:
        return flash_redirect("/apps", "App not found")
    folder = workspace_path(a["folder"])
    try:
        subprocess.run(["python3", "-m", "venv", "venv"], cwd=folder, timeout=120)
        req = folder / "requirements.txt"
        if req.exists() and req.read_text().strip():
            subprocess.run([str(folder / "venv/bin/pip"), "install", "-r", "requirements.txt"], cwd=folder, timeout=240)
        log_action(user, "app_install_requirements", a["name"], client_ip(request))
        return flash_redirect("/apps", "Requirements installed")
    except Exception as e:
        return flash_redirect("/apps", f"Install error: {e}")

@app.post("/apps/delete")
def apps_delete(request: Request, app_id: int = Form(...)):
    user = require_user(request, ["owner", "admin"])
    if not user:
        return redirect("/")
    with db() as con:
        a = con.execute("SELECT * FROM apps WHERE id=?", (app_id,)).fetchone()
        if not a:
            return flash_redirect("/apps", "App not found")
        if a["pid"] and psutil.pid_exists(int(a["pid"])):
            try:
                psutil.Process(int(a["pid"])).terminate()
            except Exception:
                pass
        con.execute("DELETE FROM apps WHERE id=?", (app_id,))
        con.commit()
    log_action(user, "app_delete", a["name"], client_ip(request))
    return flash_redirect("/apps", "App deleted")

@app.get("/apps/logs/{app_id}", response_class=HTMLResponse)
def apps_logs(request: Request, app_id: int):
    user = require_user(request, ["owner", "admin"])
    if not user:
        return redirect("/")
    with db() as con:
        a = con.execute("SELECT * FROM apps WHERE id=?", (app_id,)).fetchone()
    if not a:
        return page("Logs", "<div class='error'>App not found</div>", user, "apps")
    log_file = APP_LOG_DIR / f"{safe_app_name(a['name'])}.log"
    content = log_file.read_text(errors="replace")[-20000:] if log_file.exists() else "No logs yet."
    return page("App Logs", f"<div class='card'><h2>{a['name']} Logs</h2><pre class='terminal'>{html_escape(content)}</pre></div>", user, "apps")

# =========================
# VAULTS
# =========================

@app.get("/vaults", response_class=HTMLResponse)
def vaults_page(request: Request, msg: str = ""):
    user = require_user(request, ["owner", "admin"])
    if not user:
        return redirect("/")
    with db() as con:
        if user["role"] == "owner":
            vaults = con.execute("SELECT vaults.*, users.username FROM vaults LEFT JOIN users ON users.id=vaults.owner_id ORDER BY id DESC").fetchall()
        else:
            vaults = con.execute("SELECT vaults.*, users.username FROM vaults LEFT JOIN users ON users.id=vaults.owner_id WHERE owner_id=? ORDER BY id DESC", (user["id"],)).fetchall()
    rows = "".join(f"<tr><td><a href='/vaults/{v['id']}'>🔐 {v['name']}</a></td><td>{v['description'] or ''}</td><td>{v['username']}</td><td>{v['created_at']}</td></tr>" for v in vaults)
    body = f"""
    {f'<div class="msg">{msg}</div>' if msg else ''}
    <div class="grid2">
      <div class="card"><h2>Vaults</h2><p class="muted">Secrets are encrypted with Fernet. Backup: {KEY_PATH}</p><table class="table"><thead><tr><th>Name</th><th>Description</th><th>Owner</th><th>Created</th></tr></thead><tbody>{rows}</tbody></table></div>
      <div class="card"><h2>Create Vault</h2><form method="post" action="/vaults/create"><div class="field"><label>Name</label><input class="input" name="name" required></div><div class="field"><label>Description</label><input class="input" name="description"></div><button class="btn">Create</button></form></div>
    </div>
    """
    return page("Vaults", body, user, "vaults")

@app.post("/vaults/create")
def vault_create(request: Request, name: str = Form(...), description: str = Form("")):
    user = require_user(request, ["owner", "admin"])
    if not user:
        return redirect("/")
    with db() as con:
        con.execute("INSERT INTO vaults(name,description,owner_id,created_at) VALUES(?,?,?,?)", (name[:120], description[:500], user["id"], now()))
        con.commit()
    log_action(user, "vault_create", name, client_ip(request))
    return flash_redirect("/vaults", "Vault created")

def can_access_vault(user: sqlite3.Row, vault_id: int) -> Optional[sqlite3.Row]:
    with db() as con:
        if user["role"] == "owner":
            return con.execute("SELECT * FROM vaults WHERE id=?", (vault_id,)).fetchone()
        return con.execute("SELECT * FROM vaults WHERE id=? AND owner_id=?", (vault_id, user["id"])).fetchone()

@app.get("/vaults/{vault_id}", response_class=HTMLResponse)
def vault_detail(request: Request, vault_id: int, msg: str = ""):
    user = require_user(request, ["owner", "admin"])
    if not user:
        return redirect("/")
    vault = can_access_vault(user, vault_id)
    if not vault:
        return page("Vault", "<div class='error'>Vault not found or no access.</div>", user, "vaults")
    with db() as con:
        items = con.execute("SELECT * FROM vault_items WHERE vault_id=? ORDER BY id DESC", (vault_id,)).fetchall()
    rows = ""
    for it in items:
        rows += f"""
        <tr>
          <td>{it['title']}</td><td class="mono">{it['key_name'] or ''}</td><td><span id="sec{it['id']}" class="secret">••••••••••••</span></td><td>{it['tags'] or ''}</td>
          <td><div class="row-actions"><button class="btn small" onclick="revealSecret({it['id']})">Reveal</button><form method="post" action="/vaults/item/{it['id']}/delete"><button class="btn small danger">Delete</button></form></div></td>
        </tr>
        """
    body = f"""
    {f'<div class="msg">{msg}</div>' if msg else ''}
    <div class="grid2">
      <div class="card"><h2>🔐 {vault['name']}</h2><p class="muted">{vault['description'] or ''}</p><table class="table"><thead><tr><th>Title</th><th>Key</th><th>Secret</th><th>Tags</th><th>Actions</th></tr></thead><tbody>{rows}</tbody></table></div>
      <div class="card">
        <h2>Add Secret</h2>
        <form method="post" action="/vaults/{vault_id}/add">
          <div class="field"><label>Title</label><input class="input" name="title" required></div>
          <div class="field"><label>Username / Key</label><input class="input" name="key_name"></div>
          <div class="field"><label>Secret</label><input class="input" name="secret" type="password" required></div>
          <div class="field"><label>Notes</label><textarea class="input" name="notes"></textarea></div>
          <div class="field"><label>Tags</label><input class="input" name="tags"></div>
          <button class="btn">Encrypt & Save</button>
        </form>
      </div>
    </div>
    <script>
    async function revealSecret(id){{
      const form=new FormData();
      const r=await fetch('/vaults/item/'+id+'/reveal',{{method:'POST',body:form}});
      const j=await r.json();
      if(j.secret){{
        const e=document.getElementById('sec'+id); e.textContent=j.secret; e.classList.remove('secret');
        copyText(j.secret);
      }} else toast(j.error||'Error');
    }}
    </script>
    """
    log_action(user, "vault_opened", vault["name"], client_ip(request))
    return page("Vault Detail", body, user, "vaults")

@app.post("/vaults/{vault_id}/add")
def vault_add(request: Request, vault_id: int, title: str = Form(...), key_name: str = Form(""), secret: str = Form(...), notes: str = Form(""), tags: str = Form("")):
    user = require_user(request, ["owner", "admin"])
    if not user:
        return redirect("/")
    vault = can_access_vault(user, vault_id)
    if not vault:
        return redirect("/vaults")
    encrypted = FERNET.encrypt(secret.encode()).decode()
    with db() as con:
        con.execute("INSERT INTO vault_items(vault_id,title,key_name,encrypted_secret,notes,tags,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)", (vault_id, title[:120], key_name[:200], encrypted, notes[:1000], tags[:200], now(), now()))
        con.commit()
    log_action(user, "vault_secret_add", title, client_ip(request))
    return flash_redirect(f"/vaults/{vault_id}", "Secret added")

@app.post("/vaults/item/{item_id}/reveal")
def vault_reveal(request: Request, item_id: int):
    user = require_user(request, ["owner", "admin"])
    if not user:
        return JSONResponse({"error": "not authenticated"}, status_code=401)
    with db() as con:
        item = con.execute("SELECT vault_items.*, vaults.owner_id FROM vault_items JOIN vaults ON vaults.id=vault_items.vault_id WHERE vault_items.id=?", (item_id,)).fetchone()
    if not item or (user["role"] != "owner" and item["owner_id"] != user["id"]):
        return JSONResponse({"error": "no access"}, status_code=403)
    try:
        secret = FERNET.decrypt(item["encrypted_secret"].encode()).decode()
        log_action(user, "vault_secret_revealed", item["title"], client_ip(request))
        return {"secret": secret}
    except Exception:
        return JSONResponse({"error": "decrypt failed"}, status_code=500)

@app.post("/vaults/item/{item_id}/delete")
def vault_item_delete(request: Request, item_id: int):
    user = require_user(request, ["owner", "admin"])
    if not user:
        return redirect("/")
    with db() as con:
        item = con.execute("SELECT vault_items.*, vaults.owner_id FROM vault_items JOIN vaults ON vaults.id=vault_items.vault_id WHERE vault_items.id=?", (item_id,)).fetchone()
        if not item or (user["role"] != "owner" and item["owner_id"] != user["id"]):
            return redirect("/vaults")
        con.execute("DELETE FROM vault_items WHERE id=?", (item_id,))
        con.commit()
    log_action(user, "vault_secret_delete", item["title"], client_ip(request))
    return flash_redirect(f"/vaults/{item['vault_id']}", "Secret deleted")

# =========================
# ACTIVITY / SETTINGS / USERS
# =========================

@app.get("/activity", response_class=HTMLResponse)
def activity(request: Request, q: str = ""):
    user = require_user(request, ["owner", "admin"])
    if not user:
        return redirect("/")
    sql = "SELECT * FROM activity_logs"
    args = []
    if q:
        sql += " WHERE username LIKE ? OR action LIKE ? OR details LIKE ?"
        args = [f"%{q}%", f"%{q}%", f"%{q}%"]
    sql += " ORDER BY id DESC LIMIT 250"
    with db() as con:
        rows = con.execute(sql, args).fetchall()
    trs = "".join(f"<tr><td class='mono'>{r['created_at']}</td><td>{r['username']}</td><td>{r['ip_address']}</td><td>{r['action']}</td><td>{html_escape(r['details'] or '')}</td></tr>" for r in rows)
    body = f"""
    <div class="card"><h2>Activity Logs</h2><form><input class="input" name="q" value="{html_escape(q)}" placeholder="Search user/action/details"></form><table class="table"><thead><tr><th>Time</th><th>User</th><th>IP</th><th>Action</th><th>Details</th></tr></thead><tbody>{trs}</tbody></table></div>
    """
    return page("Activity", body, user, "activity")

@app.get("/settings", response_class=HTMLResponse)
def settings(request: Request, msg: str = ""):
    user = require_user(request, ["owner", "admin", "viewer"])
    if not user:
        return redirect("/")
    body = f"""
    {f'<div class="msg">{msg}</div>' if msg else ''}
    <div class="grid2">
      <div class="card">
        <h2>Change Password</h2>
        <form method="post" action="/settings/change-password">
          <div class="field"><label>Current Password</label><input class="input" type="password" name="current" required></div>
          <div class="field"><label>New Password</label><input class="input" type="password" name="new" required></div>
          <button class="btn">Change Password</button>
        </form>
      </div>
      <div class="card">
        <h2>System Info</h2>
        <p class="mono">Base: {BASE_DIR}<br>Workspace: {WORKSPACE_DIR}<br>Database: {DB_PATH}<br>Encryption key: {KEY_PATH}</p>
        <a class="btn" href="/settings/backup-db">Backup Database</a>
        <p class="muted">Security warning: Use firewall/VPN/HTTPS before exposing this panel publicly.</p>
      </div>
    </div>
    """
    return page("Settings", body, user, "settings")

@app.post("/settings/change-password")
def change_password(request: Request, current: str = Form(...), new: str = Form(...)):
    user = require_user(request, ["owner", "admin", "viewer"])
    if not user:
        return redirect("/")
    if len(new) < 8:
        return flash_redirect("/settings", "New password must be at least 8 characters")
    if not PWD_CONTEXT.verify(current, user["password_hash"]):
        return flash_redirect("/settings", "Current password wrong")
    with db() as con:
        con.execute("UPDATE users SET password_hash=? WHERE id=?", (PWD_CONTEXT.hash(new), user["id"]))
        con.commit()
    log_action(user, "password_changed", "Self password changed", client_ip(request))
    return flash_redirect("/settings", "Password changed")

@app.get("/settings/backup-db")
def backup_db(request: Request):
    user = require_user(request, ["owner"])
    if not user:
        return redirect("/")
    backup = DATA_DIR / f"shadowvault-backup-{datetime.utcnow().strftime('%Y%m%d-%H%M%S')}.db"
    shutil.copy2(DB_PATH, backup)
    log_action(user, "database_backup", str(backup), client_ip(request))
    return FileResponse(backup, filename=backup.name)

@app.get("/users", response_class=HTMLResponse)
def users_page(request: Request, msg: str = ""):
    user = require_user(request, ["owner"])
    if not user:
        return redirect("/")
    with db() as con:
        users = con.execute("SELECT id,username,role,is_active,created_at,last_login FROM users ORDER BY id").fetchall()
    rows = "".join(f"""
    <tr><td>{u['id']}</td><td>{u['username']}</td><td>{u['role']}</td><td>{'active' if u['is_active'] else 'disabled'}</td><td>{u['last_login'] or '-'}</td>
    <td><form method="post" action="/users/delete" onsubmit="return confirmDelete('{u['username']}')"><input type="hidden" name="user_id" value="{u['id']}"><button class="btn small danger">Delete</button></form></td></tr>
    """ for u in users)
    body = f"""
    {f'<div class="msg">{msg}</div>' if msg else ''}
    <div class="grid2">
      <div class="card"><h2>Users</h2><table class="table"><thead><tr><th>ID</th><th>User</th><th>Role</th><th>Status</th><th>Last Login</th><th>Action</th></tr></thead><tbody>{rows}</tbody></table></div>
      <div class="card"><h2>Create User</h2>
        <form method="post" action="/users/create">
          <div class="field"><label>Username</label><input class="input" name="username" required></div>
          <div class="field"><label>Password</label><input class="input" type="password" name="password" required></div>
          <div class="field"><label>Role</label><select class="input" name="role"><option>viewer</option><option>admin</option><option>owner</option></select></div>
          <button class="btn">Create</button>
        </form>
      </div>
    </div>
    """
    return page("Users", body, user, "users")

@app.post("/users/create")
def users_create(request: Request, username: str = Form(...), password: str = Form(...), role: str = Form(...)):
    user = require_user(request, ["owner"])
    if not user:
        return redirect("/")
    if role not in {"owner", "admin", "viewer"}:
        return flash_redirect("/users", "Invalid role")
    if len(password) < 6:
        return flash_redirect("/users", "Password too short")
    try:
        with db() as con:
            con.execute("INSERT INTO users(username,password_hash,role,is_active,created_at) VALUES(?,?,?,?,?)", (username.strip()[:50], PWD_CONTEXT.hash(password), role, 1, now()))
            con.commit()
        log_action(user, "user_create", username, client_ip(request))
        return flash_redirect("/users", "User created")
    except Exception as e:
        return flash_redirect("/users", f"Error: {e}")

@app.post("/users/delete")
def users_delete(request: Request, user_id: int = Form(...)):
    user = require_user(request, ["owner"])
    if not user:
        return redirect("/")
    if user_id == user["id"]:
        return flash_redirect("/users", "You cannot delete yourself")
    with db() as con:
        target = con.execute("SELECT username FROM users WHERE id=?", (user_id,)).fetchone()
        con.execute("DELETE FROM users WHERE id=?", (user_id,))
        con.commit()
    log_action(user, "user_delete", target["username"] if target else str(user_id), client_ip(request))
    return flash_redirect("/users", "User deleted")

# =========================
# STARTUP
# =========================

@app.on_event("startup")
async def startup_event():
    clean_old_sessions()
    print("\n" + "=" * 66)
    print(" ShadowVault Server Panel running")
    print(f" Local:   http://127.0.0.1:{PORT}")
    print(f" Network: http://{get_local_ip()}:{PORT}")
    print(" Default users: ansh/ansh123 and sulayer/sulayer$123")
    print(" CHANGE DEFAULT PASSWORDS AFTER FIRST LOGIN.")
    print("=" * 66 + "\n")

if __name__ == "__main__":
    uvicorn.run("shadowvault_panel:app", host=HOST, port=PORT, reload=False)
