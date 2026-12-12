"""Responsive NewBron web interface, sharing the Telegram bot's SQLite database."""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import os
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

router = APIRouter()
TZ = timezone(timedelta(hours=5))
COOKIE_NAME = "newbron_session"
CSRF_NAME = "newbron_csrf"


def database_path() -> str:
    return os.getenv("DB_PATH", "bot.db")


@contextmanager
def db():
    conn = sqlite3.connect(database_path(), timeout=20)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def stamp() -> str:
    return datetime.now(TZ).strftime("%Y-%m-%d %H:%M")


def init_webapp() -> None:
    with db() as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS web_accounts (
            web_id INTEGER PRIMARY KEY AUTOINCREMENT,
            app_user_id INTEGER NOT NULL UNIQUE,
            email TEXT NOT NULL COLLATE NOCASE UNIQUE,
            password_hash TEXT NOT NULL
        )""")
        conn.execute("""CREATE TABLE IF NOT EXISTS announcements (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            slot_id INTEGER NOT NULL,
            message TEXT NOT NULL,
            created_at TEXT NOT NULL
        )""")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_announcements_created ON announcements(created_at DESC)")
    admin_email = os.getenv("WEB_ADMIN_USER", "admin").strip().lower()
    admin_password = os.getenv("WEB_ADMIN_PASSWORD", "")
    if not admin_password:
        raise RuntimeError("WEB_ADMIN_PASSWORD sozlamasi yo'q. .env ga admin parolini kiriting.")
    with db() as conn:
        row = conn.execute("SELECT web_id FROM web_accounts WHERE email=?", (admin_email,)).fetchone()
        if not row:
            app_user_id = next_app_user_id(conn)
            add_app_user(conn, app_user_id, "NewBron Admin", "admin", None)
            conn.execute("INSERT INTO web_accounts(app_user_id,email,password_hash) VALUES(?,?,?)",
                         (app_user_id, admin_email, password_hash(admin_password)))
        else:
            account = conn.execute("SELECT app_user_id FROM web_accounts WHERE email=?", (admin_email,)).fetchone()
            conn.execute("UPDATE users SET role='admin' WHERE user_id=?", (account["app_user_id"],))


def add_app_user(conn: sqlite3.Connection, app_user_id: int, name: str, role: str, business: str | None) -> None:
    columns = {r[1] for r in conn.execute("PRAGMA table_info(users)")}
    values = {"user_id": app_user_id, "first_name": name, "role": role,
              "business_name": business, "joined_at": stamp()}
    if "registered_at" in columns:
        values["registered_at"] = stamp()
    if "last_active" in columns:
        values["last_active"] = stamp()
    if "start_count" in columns:
        values["start_count"] = 1
    names = list(values)
    conn.execute(f"INSERT INTO users({','.join(names)}) VALUES({','.join('?' for _ in names)})",
                 [values[n] for n in names])


def next_app_user_id(conn: sqlite3.Connection) -> int:
    row = conn.execute("SELECT COALESCE(MIN(user_id),0)-1 FROM users WHERE user_id<0").fetchone()
    return int(row[0])


def password_hash(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 240_000)
    return f"pbkdf2_sha256${salt.hex()}${digest.hex()}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        algorithm, salt, expected = encoded.split("$", 2)
        if algorithm != "pbkdf2_sha256":
            return False
        actual = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 240_000).hex()
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def _secret() -> bytes:
    secret = os.getenv("SESSION_SECRET", "")
    if len(secret) < 32:
        raise RuntimeError("SESSION_SECRET .env da kamida 32 belgidan iborat bo'lishi kerak.")
    return secret.encode()


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def make_cookie(user_id: int, csrf: str) -> str:
    raw = f"{user_id}:{int(datetime.now(TZ).timestamp()) + 60 * 60 * 24 * 14}:{csrf}"
    sig = hmac.new(_secret(), raw.encode(), hashlib.sha256).digest()
    return _b64(raw.encode()) + "." + _b64(sig)


def decode_cookie(token: str | None) -> tuple[int, str] | None:
    if not token or "." not in token:
        return None
    try:
        raw_part, sig_part = token.split(".", 1)
        raw = base64.urlsafe_b64decode(raw_part + "=" * (-len(raw_part) % 4)).decode()
        signature = base64.urlsafe_b64decode(sig_part + "=" * (-len(sig_part) % 4))
        expected = hmac.new(_secret(), raw.encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(signature, expected):
            return None
        user_id, expiry, csrf = raw.split(":", 2)
        if int(expiry) < int(datetime.now(TZ).timestamp()):
            return None
        return int(user_id), csrf
    except (ValueError, UnicodeDecodeError):
        return None


def current_user(request: Request) -> sqlite3.Row | None:
    session = decode_cookie(request.cookies.get(COOKIE_NAME))
    if not session:
        return None
    with db() as conn:
        return conn.execute("""SELECT a.web_id,a.email,a.app_user_id,u.first_name,u.role,u.business_name
            FROM web_accounts a JOIN users u ON u.user_id=a.app_user_id WHERE a.app_user_id=?""",
                            (session[0],)).fetchone()


def csrf_for(request: Request) -> str:
    session = decode_cookie(request.cookies.get(COOKIE_NAME))
    return session[1] if session else request.cookies.get(CSRF_NAME, "")


async def form_data(request: Request) -> dict[str, str]:
    body = (await request.body()).decode("utf-8", errors="replace")
    return {k: v[-1] for k, v in parse_qs(body, keep_blank_values=True).items()}


def csrf_ok(data: dict[str, str], request: Request) -> bool:
    return bool(csrf_for(request)) and hmac.compare_digest(data.get("csrf", ""), csrf_for(request))


def e(value: object) -> str:
    return html.escape(str(value or ""), quote=True)


CSS = """
@import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700&family=Manrope:wght@400;500;600;700;800&display=swap');
:root{--ink:#18221f;--muted:#738079;--line:#e6ebe6;--paper:#fff;--wash:#f5f7f2;--green:#176b52;--mint:#dff4e9;--lime:#d3f36b;--orange:#ffede0;--red:#a63838;--shadow:0 18px 50px #1933260c}
*{box-sizing:border-box}body{margin:0;background:var(--wash);color:var(--ink);font:15px 'DM Sans',sans-serif}h1,h2,h3,.brand{font-family:Manrope,sans-serif;letter-spacing:-.04em}a{color:inherit;text-decoration:none}button,.button{border:0;border-radius:12px;background:var(--green);color:white;padding:12px 18px;font:700 14px 'DM Sans';cursor:pointer;display:inline-flex;align-items:center;justify-content:center;gap:8px}button:hover,.button:hover{background:#10553f}.button.light,button.light{background:var(--mint);color:var(--green)}.button.outline{background:white;color:var(--ink);border:1px solid var(--line)}.danger{background:#fff0ee;color:var(--red)}input,select{width:100%;border:1px solid var(--line);border-radius:11px;padding:12px 13px;background:#fff;color:var(--ink);font:inherit;outline:none}input:focus,select:focus{border-color:var(--green);box-shadow:0 0 0 3px #176b5215}label{display:block;font-size:13px;font-weight:700;margin:13px 0 7px}.wrap{max-width:1160px;margin:auto;padding:0 24px}.top{height:76px;display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid var(--line)}.brand{font-size:22px;font-weight:800;display:flex;align-items:center;gap:9px}.brand-icon{width:34px;height:34px;border-radius:11px;background:var(--lime);display:grid;place-items:center;color:#183622;font-size:18px}.nav{display:flex;gap:22px;align-items:center;color:#54615a;font-size:14px}.nav a:hover{color:var(--green)}.nav form{margin:0}.hero{padding:62px 0 30px;display:grid;grid-template-columns:1.15fr .85fr;gap:28px;align-items:center}.eyebrow{display:inline-flex;background:var(--mint);color:var(--green);padding:8px 12px;border-radius:99px;font-size:12px;font-weight:700}.hero h1{font-size:clamp(38px,5vw,62px);line-height:1.03;margin:18px 0}.hero p{font-size:17px;color:var(--muted);line-height:1.6;max-width:560px}.hero-card{background:var(--green);color:#fff;border-radius:24px;padding:30px;min-height:260px;position:relative;overflow:hidden}.hero-card:after{content:'↗';position:absolute;font-size:210px;line-height:1;right:12px;bottom:-58px;color:#ffffff13;font-weight:800}.hero-card h2{font-size:28px;margin:0 0 12px;max-width:330px}.hero-card p{color:#d2e3d9;max-width:300px;font-size:15px}.hero-card .pill{background:#ffffff1f;color:#e5ffad}.section-head{display:flex;align-items:end;justify-content:space-between;margin:36px 0 18px}.section-head h2{margin:0;font-size:27px}.muted{color:var(--muted)}.grid{display:grid;grid-template-columns:repeat(3,1fr);gap:16px}.card{background:#fff;border:1px solid var(--line);border-radius:17px;padding:19px;box-shadow:var(--shadow)}.slot-card{display:flex;flex-direction:column;gap:11px}.slot-top{display:flex;justify-content:space-between;align-items:center}.tag{font-size:11px;font-weight:700;background:var(--mint);color:var(--green);padding:7px 10px;border-radius:99px}.tag.orange{background:var(--orange);color:#9a5728}.slot-card h3{font-size:18px;margin:2px 0}.slot-meta{display:flex;gap:8px;align-items:center;color:var(--muted);font-size:13px}.slot-bottom{margin-top:auto;padding-top:15px;border-top:1px solid var(--line);display:flex;align-items:center;justify-content:space-between}.price{font-weight:800;font-size:17px}.notice{padding:14px 16px;border-radius:12px;background:var(--mint);color:var(--green);margin:16px 0}.notice.error{background:#fff0ee;color:var(--red)}.form-card{max-width:490px;margin:54px auto;background:white;border:1px solid var(--line);padding:30px;border-radius:20px;box-shadow:var(--shadow)}.form-card h1{font-size:32px;margin:0 0 8px}.form-card form>button{width:100%;margin-top:19px}.switch{margin-top:18px;color:var(--muted);font-size:14px}.dashboard{padding:38px 0}.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:13px;margin:22px 0}.stat{padding:17px 19px;background:white;border:1px solid var(--line);border-radius:15px}.stat strong{display:block;font:800 27px Manrope}.stat span{font-size:12px;color:var(--muted)}.two{display:grid;grid-template-columns:1fr 1fr;gap:18px}.panel{background:white;border:1px solid var(--line);border-radius:17px;padding:21px;margin:15px 0}.panel h2{font-size:20px;margin:0 0 12px}.row{display:flex;align-items:center;justify-content:space-between;gap:16px;padding:13px 0;border-top:1px solid var(--line)}.row:first-of-type{border-top:0}.row small{display:block;color:var(--muted);margin-top:4px}.inline{display:inline}.inline button{padding:9px 12px;font-size:12px}.table-scroll{overflow:auto}table{border-collapse:collapse;width:100%;min-width:640px;text-align:left}th,td{padding:12px 10px;border-bottom:1px solid var(--line);font-size:13px}th{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.06em}.empty{padding:25px;text-align:center;color:var(--muted);background:white;border:1px dashed #dce4dc;border-radius:15px}.footer{padding:36px 0;margin-top:55px;border-top:1px solid var(--line);color:var(--muted);font-size:13px}.auto-refresh{font-size:12px;color:var(--muted)}
@media(max-width:850px){.grid{grid-template-columns:repeat(2,1fr)}.hero{grid-template-columns:1fr}.hero-card{min-height:200px}.stats{grid-template-columns:repeat(2,1fr)}}@media(max-width:600px){.wrap{padding:0 16px}.top{height:auto;min-height:68px;align-items:flex-start;padding:16px 0;gap:12px;flex-direction:column}.nav{width:100%;gap:15px;flex-wrap:wrap}.hero{padding:39px 0 18px}.hero h1{font-size:43px}.hero p{font-size:15px}.grid,.two{grid-template-columns:1fr}.section-head{align-items:flex-start;gap:8px;flex-direction:column}.form-card{margin:30px auto;padding:23px}.dashboard{padding:25px 0}}
"""


def layout(title: str, body: str, user: sqlite3.Row | None = None, csrf: str = "") -> HTMLResponse:
    links = ['<a href="/">Bo\'sh vaqtlar</a>']
    if user:
        links.append('<a href="/my">Bronlarim</a>')
        if user["role"] == "provider":
            links.append('<a href="/provider">Xizmat paneli</a>')
        if user["role"] == "admin":
            links.append('<a href="/admin">Admin panel</a>')
        links.append(f'<form action="/logout" method="post"><input type="hidden" name="csrf" value="{e(csrf)}"><button class="light" type="submit">Chiqish</button></form>')
    else:
        links += ['<a href="/login">Kirish</a>', '<a class="button" href="/register">Ro\'yxatdan o\'tish</a>']
    document = f'''<!doctype html><html lang="uz"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="theme-color" content="#f5f7f2"><script src="https://telegram.org/js/telegram-web-app.js?65"></script><title>{e(title)} · NewBron</title><style>{CSS}</style></head><body><div class="wrap"><header class="top"><a class="brand" href="/"><span class="brand-icon">N</span>NewBron</a><nav class="nav">{"".join(links)}</nav></header><main>{body}</main><footer class="footer">NewBron · Bo'sh vaqtlarni band qilish platformasi</footer></div><script>if(window.Telegram&&window.Telegram.WebApp){{window.Telegram.WebApp.ready();window.Telegram.WebApp.expand()}}</script></body></html>'''
    return HTMLResponse(document)


def set_csrf_cookie(response: Response, value: str) -> None:
    response.set_cookie(CSRF_NAME, value, httponly=False, samesite="lax", max_age=60 * 60 * 24 * 14)


def sign_in(response: Response, user_id: int) -> None:
    csrf = secrets.token_urlsafe(24)
    response.set_cookie(COOKIE_NAME, make_cookie(user_id, csrf), httponly=True, samesite="lax",
                        max_age=60 * 60 * 24 * 14, secure=os.getenv("COOKIE_SECURE", "0") == "1")
    set_csrf_cookie(response, csrf)


def slot_rows() -> list[sqlite3.Row]:
    with db() as conn:
        return conn.execute("""SELECT s.id,s.provider_id,s.service,s.starts_at,s.price,s.status,
            u.business_name FROM slots s JOIN users u ON u.user_id=s.provider_id
            WHERE s.status='open' AND s.starts_at>=? ORDER BY s.starts_at LIMIT 60""", (stamp(),)).fetchall()


def slot_cards(rows: list[sqlite3.Row], user: sqlite3.Row | None, csrf: str) -> str:
    if not rows:
        return '<div class="empty">Hozircha bo\'sh vaqt yo\'q. Yangi vaqtlar paydo bo\'lsa shu yerda ko\'rinadi.</div>'
    cards = []
    for slot in rows:
        is_reopened = False
        with db() as conn:
            is_reopened = conn.execute("SELECT 1 FROM announcements WHERE slot_id=? LIMIT 1", (slot["id"],)).fetchone() is not None
        badge = '<span class="tag orange">Yangi bo\'shagan vaqt</span>' if is_reopened else '<span class="tag">Ochiq vaqt</span>'
        if user and user["role"] == "user":
            action = f'<form action="/book/{slot["id"]}" method="post"><input type="hidden" name="csrf" value="{e(csrf)}"><button type="submit">Navbatni band qilish <span>→</span></button></form>'
        elif not user:
            action = '<a class="button" href="/login">Kirish va band qilish →</a>'
        else:
            action = '<span class="muted">Mijozlar uchun ochiq</span>'
        price = f'{slot["price"]:,} so\'m' if slot["price"] else 'Narxni so\'rang'
        cards.append(f'''<article class="card slot-card"><div class="slot-top">{badge}<span class="slot-meta">#{slot['id']}</span></div><div><h3>{e(slot['service'])}</h3><div class="slot-meta">⌂ &nbsp;{e(slot['business_name'] or 'Xizmat ko\'rsatuvchi')}</div><div class="slot-meta" style="margin-top:8px">◷ &nbsp;{e(slot['starts_at'])}</div></div><div class="slot-bottom"><span class="price">{e(price)}</span>{action}</div></article>''')
    return "".join(cards)


def announcements_html() -> str:
    with db() as conn:
        rows = conn.execute("""SELECT a.message,a.created_at,s.service,s.starts_at,u.business_name
            FROM announcements a JOIN slots s ON s.id=a.slot_id
            JOIN users u ON u.user_id=s.provider_id ORDER BY a.id DESC LIMIT 4""").fetchall()
    if not rows:
        return ""
    items = "".join(f'<div class="row"><div><span class="tag orange">Yangi</span> <b>{e(r["business_name"] or "Xizmat")}</b><small>{e(r["service"])} · {e(r["starts_at"])}</small></div><span class="slot-meta">{e(r["created_at"])}</span></div>' for r in rows)
    return f'<section class="panel"><h2>Yangi bo\'shagan vaqtlar</h2>{items}</section>'


def require_role(request: Request, allowed: set[str]) -> tuple[sqlite3.Row | None, HTMLResponse | None]:
    user = current_user(request)
    if not user:
        return None, RedirectResponse("/login?next=" + request.url.path, status_code=303)
    if user["role"] not in allowed:
        return None, layout("Ruxsat yo'q", '<section class="form-card"><h1>Ruxsat yo\'q</h1><p class="muted">Bu sahifa sizning hisobingiz uchun ochiq emas.</p><a class="button" href="/">Bosh sahifaga</a></section>', user, csrf_for(request))
    return user, None


@router.get("/", response_class=HTMLResponse)
async def home(request: Request):
    user = current_user(request)
    csrf = csrf_for(request) or secrets.token_urlsafe(24)
    hero = '''<section class="hero"><div><span class="eyebrow">Vaqtni qadrlaydigan xizmatlar uchun</span><h1>Bo'sh vaqt qolmasin.</h1><p>Bekor bo'lgan bronlar yana mijozlarga taklif qilinadi. Sizga mos vaqtni toping va bir necha soniyada band qiling.</p><a class="button" href="#open">Bo'sh vaqtlarni ko'rish ↓</a></div><aside class="hero-card"><span class="eyebrow pill">NEWBRON · NAVBAT TIZIMI</span><h2>Bir vaqt. Bir mijoz. Aniq bron.</h2><p>Birinchi bo'lib tasdiqlagan mijoz bo'sh vaqtni band qiladi.</p></aside></section>'''
    body = hero + announcements_html() + f'''<section id="open"><div class="section-head"><div><span class="eyebrow">Hozir mavjud</span><h2>Bo'sh vaqtlar</h2></div><span class="auto-refresh">Ro'yxat avtomatik yangilanadi</span></div><div class="grid" id="slots">{slot_cards(slot_rows(), user, csrf)}</div></section><script>setInterval(async()=>{{try{{const r=await fetch('/fragments/open-slots',{{cache:'no-store'}});if(r.ok)document.getElementById('slots').innerHTML=await r.text()}}catch(e){{}}}},12000)</script>'''
    response = layout("Bo'sh vaqtlarni band qiling", body, user, csrf)
    if not request.cookies.get(COOKIE_NAME) and not request.cookies.get(CSRF_NAME):
        set_csrf_cookie(response, csrf)
    return response


@router.get("/fragments/open-slots", response_class=HTMLResponse)
async def open_slots_fragment(request: Request):
    return HTMLResponse(slot_cards(slot_rows(), current_user(request), csrf_for(request)))


@router.get("/register", response_class=HTMLResponse)
async def register_page(request: Request):
    if current_user(request):
        return RedirectResponse("/", status_code=303)
    csrf = csrf_for(request) or secrets.token_urlsafe(24)
    response = layout("Hisob yaratish", f'''<section class="form-card"><span class="eyebrow">Yangi mijoz</span><h1>Hisob yarating</h1><p class="muted">Bo'sh vaqtlarni toping, bron qiling va boshqaring.</p><form method="post" action="/register"><input type="hidden" name="csrf" value="{e(csrf)}"><label>Ismingiz</label><input name="name" required maxlength="80" autocomplete="name" placeholder="Ism Familiya"><label>Email</label><input type="email" name="email" required maxlength="180" autocomplete="email" placeholder="siz@example.com"><label>Parol</label><input type="password" name="password" required minlength="8" autocomplete="new-password" placeholder="Kamida 8 belgi"><button type="submit">Hisob yaratish →</button></form><div class="switch">Hisobingiz bormi? <a href="/login"><b>Kirish</b></a></div></section>''')
    if not request.cookies.get(CSRF_NAME):
        set_csrf_cookie(response, csrf)
    return response


@router.post("/register")
async def register_submit(request: Request):
    data = await form_data(request)
    if not csrf_ok(data, request):
        return layout("Xatolik", '<section class="form-card"><h1>Sahifani yangilang</h1><p class="muted">Forma xavfsizlik muddati tugagan.</p><a class="button" href="/register">Qayta urinish</a></section>')
    name, email, password = data.get("name", "").strip(), data.get("email", "").strip().lower(), data.get("password", "")
    if len(name) < 2 or len(email) > 180 or "@" not in email or len(password) < 8:
        return layout("Xatolik", '<section class="form-card"><h1>Ma\'lumotni tekshiring</h1><p class="muted">Ism kiriting, email to\'g\'ri bo\'lsin va parol kamida 8 belgidan iborat bo\'lsin.</p><a class="button" href="/register">Qayta urinish</a></section>')
    with db() as conn:
        if conn.execute("SELECT 1 FROM web_accounts WHERE email=?", (email,)).fetchone():
            return layout("Email ishlatilgan", '<section class="form-card"><h1>Email band</h1><p class="muted">Bu email bilan hisob mavjud.</p><a class="button" href="/login">Kirish</a></section>')
        app_id = next_app_user_id(conn)
        add_app_user(conn, app_id, name, "user", None)
        conn.execute("INSERT INTO web_accounts(app_user_id,email,password_hash) VALUES(?,?,?)",
                     (app_id, email, password_hash(password)))
        web_id = int(conn.execute("SELECT web_id FROM web_accounts WHERE app_user_id=?", (app_id,)).fetchone()[0])
    response = RedirectResponse("/", status_code=303)
    sign_in(response, app_id)
    return response


@router.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    if current_user(request):
        return RedirectResponse("/", status_code=303)
    csrf = csrf_for(request) or secrets.token_urlsafe(24)
    next_path = request.query_params.get("next", "/")
    if not next_path.startswith("/") or next_path.startswith("//"):
        next_path = "/"
    response = layout("Kirish", f'''<section class="form-card"><span class="eyebrow">Xush kelibsiz</span><h1>Hisobga kiring</h1><p class="muted">Bronlarni boshqarish uchun email va parolingizni kiriting.</p><form method="post" action="/login"><input type="hidden" name="csrf" value="{e(csrf)}"><input type="hidden" name="next" value="{e(next_path)}"><label>Email yoki admin nomi</label><input name="email" required autocomplete="username" placeholder="email yoki admin"><label>Parol</label><input type="password" name="password" required autocomplete="current-password" placeholder="Parolingiz"><button type="submit">Kirish →</button></form><div class="switch">Yangi foydalanuvchimisiz? <a href="/register"><b>Hisob yarating</b></a></div></section>''')
    if not request.cookies.get(CSRF_NAME):
        set_csrf_cookie(response, csrf)
    return response


@router.post("/login")
async def login_submit(request: Request):
    data = await form_data(request)
    if not csrf_ok(data, request):
        return RedirectResponse("/login", status_code=303)
    email, password = data.get("email", "").strip().lower(), data.get("password", "")
    with db() as conn:
        row = conn.execute("SELECT app_user_id,password_hash FROM web_accounts WHERE email=? COLLATE NOCASE", (email,)).fetchone()
    if not row or not verify_password(password, row["password_hash"]):
        return layout("Kirish xatosi", '<section class="form-card"><h1>Kirish amalga oshmadi</h1><p class="muted">Email yoki parol noto\'g\'ri.</p><a class="button" href="/login">Qayta urinish</a></section>')
    next_path = data.get("next", "/")
    if not next_path.startswith("/") or next_path.startswith("//"):
        next_path = "/"
    response = RedirectResponse(next_path, status_code=303)
    sign_in(response, int(row["app_user_id"]))
    return response


@router.post("/logout")
async def logout(request: Request):
    data = await form_data(request)
    if not csrf_ok(data, request):
        return RedirectResponse("/", status_code=303)
    response = RedirectResponse("/", status_code=303)
    response.delete_cookie(COOKIE_NAME)
    response.delete_cookie(CSRF_NAME)
    return response


@router.get("/my", response_class=HTMLResponse)
async def my_bookings(request: Request):
    user, error = require_role(request, {"user"})
    if error:
        return error
    csrf = csrf_for(request)
    with db() as conn:
        rows = conn.execute("""SELECT b.id booking_id,s.service,s.starts_at,s.price,u.business_name
            FROM bookings b JOIN slots s ON s.id=b.slot_id JOIN users u ON u.user_id=s.provider_id
            WHERE b.customer_id=? AND b.status='confirmed' ORDER BY s.starts_at""", (user["app_user_id"],)).fetchall()
    if rows:
        body_rows = "".join(f'''<div class="row"><div><b>{e(r['service'])}</b><small>{e(r['business_name'] or 'Xizmat')} · {e(r['starts_at'])} · #{r['booking_id']}</small></div><form method="post" action="/cancel/{r['booking_id']}"><input type="hidden" name="csrf" value="{e(csrf)}"><button class="danger" type="submit">Bekor qilish</button></form></div>''' for r in rows)
    else:
        body_rows = '<div class="empty">Faol bron yo\'q. Mos vaqtni bosh sahifadan topishingiz mumkin.</div>'
    body = f'<section class="dashboard"><span class="eyebrow">Mijoz kabineti</span><h1>Bronlarim</h1><section class="panel">{body_rows}</section><a class="button" href="/#open">Bo\'sh vaqt topish →</a></section>'
    return layout("Bronlarim", body, user, csrf)


@router.post("/book/{slot_id}")
async def book_slot(request: Request, slot_id: int):
    user = current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    if user["role"] != "user":
        return layout("Mijoz hisobi kerak", '<section class="form-card"><h1>Mijoz hisobi kerak</h1><p class="muted">Bronni mijoz akkauntidan band qiling.</p><a class="button" href="/">Bosh sahifaga</a></section>', user, csrf_for(request))
    data = await form_data(request)
    if not csrf_ok(data, request):
        return RedirectResponse("/", status_code=303)
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        slot = conn.execute("""SELECT id,provider_id FROM slots
            WHERE id=? AND status='open' AND starts_at>=?""", (slot_id, stamp())).fetchone()
        if not slot or slot["provider_id"] == user["app_user_id"]:
            return RedirectResponse("/?notice=unavailable#open", status_code=303)
        conn.execute("UPDATE slots SET status='booked' WHERE id=? AND status='open'", (slot_id,))
        conn.execute("INSERT INTO bookings(slot_id,customer_id,created_at) VALUES(?,?,?)",
                     (slot_id, user["app_user_id"], stamp()))
    return RedirectResponse("/my?notice=booked", status_code=303)


def cancel(booking_id: int, actor_id: int, role: str) -> bool:
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("""SELECT b.id,b.customer_id,b.slot_id,s.provider_id,s.service,s.starts_at
            FROM bookings b JOIN slots s ON s.id=b.slot_id
            WHERE b.id=? AND b.status='confirmed'""", (booking_id,)).fetchone()
        if not row or not (role == "admin" or row["customer_id"] == actor_id or
                           (role == "provider" and row["provider_id"] == actor_id)):
            return False
        conn.execute("UPDATE bookings SET status='cancelled',cancelled_at=? WHERE id=?", (stamp(), booking_id))
        if row["starts_at"] >= stamp():
            conn.execute("UPDATE slots SET status='open' WHERE id=?", (row["slot_id"],))
            conn.execute("INSERT INTO announcements(slot_id,message,created_at) VALUES(?,?,?)",
                         (row["slot_id"], f"Bekor qilingan bron o'rniga bo'sh vaqt: {row['service']}", stamp()))
        else:
            conn.execute("UPDATE slots SET status='closed' WHERE id=?", (row["slot_id"],))
        return True


@router.post("/cancel/{booking_id}")
async def cancel_booking(request: Request, booking_id: int):
    user = current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    data = await form_data(request)
    if not csrf_ok(data, request):
        return RedirectResponse("/", status_code=303)
    ok = cancel(booking_id, user["app_user_id"], user["role"])
    target = "/admin" if user["role"] == "admin" else ("/provider" if user["role"] == "provider" else "/my")
    return RedirectResponse(target + ("?notice=cancelled" if ok else "?notice=not_found"), status_code=303)


@router.get("/provider", response_class=HTMLResponse)
async def provider_page(request: Request):
    user, error = require_role(request, {"provider"})
    if error:
        return error
    csrf = csrf_for(request)
    with db() as conn:
        bookings = conn.execute("""SELECT b.id,b.customer_id,s.service,s.starts_at,s.price,u.first_name,a.email
            FROM bookings b JOIN slots s ON s.id=b.slot_id
            JOIN users u ON u.user_id=b.customer_id
            LEFT JOIN web_accounts a ON a.app_user_id=b.customer_id
            WHERE s.provider_id=? AND b.status='confirmed' ORDER BY s.starts_at""", (user["app_user_id"],)).fetchall()
        slots = conn.execute("SELECT id,service,starts_at,status FROM slots WHERE provider_id=? ORDER BY starts_at DESC LIMIT 30", (user["app_user_id"],)).fetchall()
    booking_rows = "".join(f'''<div class="row"><div><b>{e(r['service'])} · {e(r['starts_at'])}</b><small>{e(r['first_name'])} · {e(r['email'] or 'Telegram mijoz')} · bron #{r['id']}</small></div><form method="post" action="/cancel/{r['id']}"><input type="hidden" name="csrf" value="{e(csrf)}"><button class="danger" type="submit">Bekor qilish</button></form></div>''' for r in bookings) or '<div class="empty">Hozircha bron yo\'q.</div>'
    slot_rows_html = "".join(f'''<div class="row"><div><b>{e(r["service"])}</b><small>{e(r["starts_at"])} · ID #{r["id"]}</small></div><div><span class="tag">{e(r["status"])}</span>{f'<form method="post" action="/provider/slots/{r["id"]}/close" style="margin-top:8px"><input type="hidden" name="csrf" value="{e(csrf)}"><button class="danger" type="submit">Yopish</button></form>' if r['status']=='open' else ''}</div></div>''' for r in slots) or '<div class="empty">E\'lon qilingan vaqtlar yo\'q.</div>'
    body = f'''<section class="dashboard"><span class="eyebrow">Xizmat ko'rsatuvchi</span><h1>{e(user['business_name'] or 'Tashkilot')} paneli</h1><div class="two"><section class="panel"><h2>Bo'sh vaqt e'lon qilish</h2><form method="post" action="/provider/slots"><input type="hidden" name="csrf" value="{e(csrf)}"><label>Xizmat nomi</label><input name="service" required maxlength="100" placeholder="Masalan, Soch olish"><label>Sana va vaqt</label><input name="starts_at" type="datetime-local" required><label>Narx (so'm)</label><input name="price" type="number" min="0" value="0"><button type="submit" style="margin-top:16px">Vaqtni e'lon qilish →</button></form></section><section class="panel"><h2>Oxirgi e'lon qilingan vaqtlar</h2>{slot_rows_html}</section></div><section class="panel"><h2>Faol mijoz bronlari</h2>{booking_rows}</section></section>'''
    return layout("Xizmat paneli", body, user, csrf)


@router.post("/provider/slots")
async def provider_create_slot(request: Request):
    user, error = require_role(request, {"provider"})
    if error:
        return error
    data = await form_data(request)
    if not csrf_ok(data, request):
        return RedirectResponse("/provider", status_code=303)
    service = data.get("service", "").strip()
    try:
        starts = datetime.strptime(data.get("starts_at", ""), "%Y-%m-%dT%H:%M").replace(tzinfo=TZ)
        price = int(data.get("price", "0"))
        if not service or starts <= datetime.now(TZ) or price < 0:
            raise ValueError
    except ValueError:
        return RedirectResponse("/provider?notice=invalid", status_code=303)
    with db() as conn:
        conn.execute("INSERT INTO slots(provider_id,service,starts_at,price,created_at) VALUES(?,?,?,?,?)",
                     (user["app_user_id"], service, starts.strftime("%Y-%m-%d %H:%M"), price, stamp()))
    return RedirectResponse("/provider?notice=created", status_code=303)


@router.post("/provider/slots/{slot_id}/close")
async def provider_close_slot(request: Request, slot_id: int):
    user, error = require_role(request, {"provider"})
    if error:
        return error
    data = await form_data(request)
    if not csrf_ok(data, request):
        return RedirectResponse("/provider", status_code=303)
    with db() as conn:
        conn.execute("UPDATE slots SET status='closed' WHERE id=? AND provider_id=? AND status='open'",
                     (slot_id, user["app_user_id"]))
    return RedirectResponse("/provider?notice=closed", status_code=303)


@router.get("/admin", response_class=HTMLResponse)
async def admin_page(request: Request):
    user, error = require_role(request, {"admin"})
    if error:
        return error
    csrf = csrf_for(request)
    with db() as conn:
        customers = conn.execute("SELECT COUNT(*) FROM users WHERE role='user'").fetchone()[0]
        providers = conn.execute("SELECT COUNT(*) FROM users WHERE role='provider'").fetchone()[0]
        bookings_count = conn.execute("SELECT COUNT(*) FROM bookings WHERE status='confirmed'").fetchone()[0]
        open_count = conn.execute("SELECT COUNT(*) FROM slots WHERE status='open' AND starts_at>=?", (stamp(),)).fetchone()[0]
        bookings = conn.execute("""SELECT b.id,b.customer_id,b.status,b.created_at,s.service,s.starts_at,s.price,
            p.business_name,c.first_name,ca.email FROM bookings b JOIN slots s ON s.id=b.slot_id
            JOIN users p ON p.user_id=s.provider_id JOIN users c ON c.user_id=b.customer_id
            LEFT JOIN web_accounts ca ON ca.app_user_id=b.customer_id ORDER BY b.id DESC LIMIT 60""").fetchall()
        provider_list = conn.execute("""SELECT u.business_name,a.email FROM users u JOIN web_accounts a
            ON a.app_user_id=u.user_id WHERE u.role='provider' ORDER BY u.business_name""").fetchall()
        announcements = conn.execute("""SELECT a.created_at,a.message,s.starts_at,s.service,u.business_name
            FROM announcements a JOIN slots s ON s.id=a.slot_id JOIN users u ON u.user_id=s.provider_id
            ORDER BY a.id DESC LIMIT 12""").fetchall()
        open_slots = conn.execute("""SELECT s.id,s.service,s.starts_at,s.price,u.business_name
            FROM slots s JOIN users u ON u.user_id=s.provider_id
            WHERE s.status='open' AND s.starts_at>=? ORDER BY s.starts_at LIMIT 60""", (stamp(),)).fetchall()
    stats = f'''<div class="stats"><div class="stat"><strong>{customers}</strong><span>Mijozlar</span></div><div class="stat"><strong>{providers}</strong><span>Xizmat ko'rsatuvchilar</span></div><div class="stat"><strong>{bookings_count}</strong><span>Faol bronlar</span></div><div class="stat"><strong>{open_count}</strong><span>Ochiq vaqtlar</span></div></div>'''
    provider_rows = "".join(f'<div class="row"><div><b>{e(r["business_name"] or "Xizmat")}</b><small>{e(r["email"])}</small></div><span class="tag">Faol</span></div>' for r in provider_list) or '<div class="empty">Xizmat ko\'rsatuvchi qo\'shilmagan.</div>'
    if bookings:
        table = "".join(f'''<tr><td>#{r['id']}</td><td>{e(r['first_name'])}<br><small>{e(r['email'] or 'Telegram')}</small></td><td>{e(r['business_name'] or 'Xizmat')}</td><td>{e(r['service'])}<br><small>{e(r['starts_at'])}</small></td><td><span class="tag">{e(r['status'])}</span></td><td>{'<form method="post" action="/cancel/' + str(r['id']) + '"><input type="hidden" name="csrf" value="' + e(csrf) + '"><button class="danger" type="submit">Bekor qilish</button></form>' if r['status']=='confirmed' else '—'}</td></tr>''' for r in bookings)
    else:
        table = '<tr><td colspan="6" class="muted">Bronlar hali yo\'q.</td></tr>'
    announcement_rows = "".join(f'<div class="row"><div><b>{e(r["business_name"] or "Xizmat")} · {e(r["service"])}</b><small>Yangi bo\'sh vaqt · {e(r["starts_at"])}</small></div><span class="slot-meta">{e(r["created_at"])}</span></div>' for r in announcements) or '<div class="empty">Bekor qilingan bronlar bo\'yicha e\'lonlar shu yerda ko\'rinadi.</div>'
    open_slot_rows = "".join(f'''<div class="row"><div><b>{e(r['business_name'] or 'Tashkilot')} · {e(r['service'])}</b><small>{e(r['starts_at'])} · {e(f"{r['price']:,} so'm" if r['price'] else 'Narx belgilanmagan')} · vaqt #{r['id']}</small></div><form method="post" action="/admin/slots/{r['id']}/close"><input type="hidden" name="csrf" value="{e(csrf)}"><button class="danger" type="submit">Yopish</button></form></div>''' for r in open_slots) or '<div class="empty">Hozir ochiq vaqtlar yo\'q.</div>'
    body = f'''<section class="dashboard"><span class="eyebrow">Boshqaruv</span><h1>Admin panel</h1><p class="muted">Tashkilotlarni, bronlarni va bo'sh vaqt e'lonlarini boshqaring.</p>{stats}<div class="two"><section class="panel"><h2>Xizmat ko'rsatuvchi qo'shish</h2><form method="post" action="/admin/providers"><input type="hidden" name="csrf" value="{e(csrf)}"><label>Tashkilot nomi</label><input name="business" required maxlength="100" placeholder="Masalan, NewBron Salon"><label>Login email</label><input type="email" name="email" required maxlength="180" placeholder="salon@example.com"><label>Vaqtinchalik parol</label><input type="password" name="password" minlength="8" required placeholder="Kamida 8 belgi"><button type="submit" style="margin-top:16px">Xizmat ko'rsatuvchi yaratish →</button></form></section><section class="panel"><h2>Tashkilotlar</h2>{provider_rows}</section></div><section class="panel"><h2>Ochiq vaqtlar</h2>{open_slot_rows}</section><section class="panel"><h2>Barcha bronlar</h2><div class="table-scroll"><table><thead><tr><th>ID</th><th>Mijoz</th><th>Tashkilot</th><th>Xizmat va vaqt</th><th>Holat</th><th>Amal</th></tr></thead><tbody>{table}</tbody></table></div></section><section class="panel"><h2>Bekor qilingan bronlar · yangi bo'sh vaqtlar</h2>{announcement_rows}</section></section>'''
    return layout("Admin panel", body, user, csrf)


@router.post("/admin/providers")
async def admin_create_provider(request: Request):
    user, error = require_role(request, {"admin"})
    if error:
        return error
    data = await form_data(request)
    if not csrf_ok(data, request):
        return RedirectResponse("/admin", status_code=303)
    business = data.get("business", "").strip()
    email = data.get("email", "").strip().lower()
    password = data.get("password", "")
    if len(business) < 2 or "@" not in email or len(password) < 8:
        return RedirectResponse("/admin?notice=invalid", status_code=303)
    try:
        with db() as conn:
            if conn.execute("SELECT 1 FROM web_accounts WHERE email=?", (email,)).fetchone():
                return RedirectResponse("/admin?notice=email_exists", status_code=303)
            app_id = next_app_user_id(conn)
            add_app_user(conn, app_id, business, "provider", business)
            conn.execute("INSERT INTO web_accounts(app_user_id,email,password_hash) VALUES(?,?,?)",
                         (app_id, email, password_hash(password)))
    except sqlite3.IntegrityError:
        return RedirectResponse("/admin?notice=email_exists", status_code=303)
    return RedirectResponse("/admin?notice=provider_created", status_code=303)


@router.post("/admin/slots/{slot_id}/close")
async def admin_close_slot(request: Request, slot_id: int):
    user, error = require_role(request, {"admin"})
    if error:
        return error
    data = await form_data(request)
    if not csrf_ok(data, request):
        return RedirectResponse("/admin", status_code=303)
    with db() as conn:
        conn.execute("UPDATE slots SET status='closed' WHERE id=? AND status='open'", (slot_id,))
    return RedirectResponse("/admin?notice=closed", status_code=303)


@router.get("/api/open-slots")
async def api_open_slots():
    rows = slot_rows()
    return JSONResponse([{"id": r["id"], "business": r["business_name"], "service": r["service"],
                         "starts_at": r["starts_at"], "price": r["price"]} for r in rows])
