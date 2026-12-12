"""NewBron: Telegram orqali xizmat bron qilish boti.

Ishga tushirish: python main.py
Majburiy sozlama: .env ichida BOT_TOKEN.
"""
from __future__ import annotations

import asyncio
import contextlib
import html
import logging
import os
import re
import sqlite3
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timedelta, timezone

from aiogram import Bot, Dispatcher, F, Router
from aiogram.client.default import DefaultBotProperties
from aiogram.enums import ParseMode
from aiogram.exceptions import TelegramForbiddenError
from aiogram.filters import Command, CommandObject
from aiogram.types import (
    CallbackQuery,
    ErrorEvent,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    KeyboardButton,
    MenuButtonWebApp,
    Message,
    ReplyKeyboardMarkup,
    ReplyKeyboardRemove,
    Update,
    WebAppInfo,
)
from dotenv import load_dotenv
from fastapi import FastAPI, Header, HTTPException, Request

load_dotenv()
logging.basicConfig(level=logging.INFO)
log = logging.getLogger("newbron")

BOT_TOKEN = os.getenv("BOT_TOKEN", "")
DB_PATH = os.getenv("DB_PATH", "bot.db")
WEBHOOK_URL = os.getenv("WEBHOOK_URL", "").rstrip("/")
WEBHOOK_SECRET = os.getenv("WEBHOOK_SECRET", "")
ADMIN_API_TOKEN = os.getenv("ADMIN_API_TOKEN", "")
WEB_APP_URL = os.getenv("WEB_APP_URL", os.getenv("RENDER_EXTERNAL_URL", "")).rstrip("/")
ADMIN_PHONE = re.sub(r"\D", "", os.getenv("ADMIN_PHONE", "+998914125909"))
ADMIN_IDS = {int(value) for value in os.getenv("ADMIN_IDS", "").split(",") if value.strip().isdigit()}
TZ = timezone(timedelta(hours=5))
WEBHOOK_PATH = "/webhook"


def now() -> datetime:
    return datetime.now(TZ)


def now_text() -> str:
    return now().strftime("%Y-%m-%d %H:%M")


@contextmanager
def db():
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    with db() as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("""CREATE TABLE IF NOT EXISTS users (
            user_id INTEGER PRIMARY KEY,
            username TEXT,
            first_name TEXT,
            phone TEXT,
            role TEXT NOT NULL DEFAULT 'user',
            business_name TEXT,
            joined_at TEXT NOT NULL
        )""")
        # Old NewBron prototype DBs used registered_at/last_active instead of joined_at.
        columns = {row[1] for row in conn.execute("PRAGMA table_info(users)")}
        for name, declaration in (
            ("phone", "TEXT"), ("role", "TEXT NOT NULL DEFAULT 'user'"),
            ("business_name", "TEXT"), ("joined_at", "TEXT NOT NULL DEFAULT ''"),
        ):
            if name not in columns:
                conn.execute(f"ALTER TABLE users ADD COLUMN {name} {declaration}")
        columns = {row[1] for row in conn.execute("PRAGMA table_info(users)")}
        if "registered_at" in columns:
            conn.execute("UPDATE users SET joined_at=registered_at WHERE joined_at='' OR joined_at IS NULL")
        conn.execute("UPDATE users SET joined_at=? WHERE joined_at='' OR joined_at IS NULL", (now_text(),))
        # Migrate phone numbers from the earlier prototype, when that table exists.
        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "user_phones" in tables:
            conn.execute("UPDATE users SET phone=(SELECT phone FROM user_phones p WHERE p.user_id=users.user_id) "
                         "WHERE phone IS NULL AND EXISTS (SELECT 1 FROM user_phones p WHERE p.user_id=users.user_id)")
        if ADMIN_PHONE:
            conn.execute("UPDATE users SET role='admin' WHERE phone=?", (ADMIN_PHONE,))
        conn.execute("""CREATE TABLE IF NOT EXISTS slots (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            provider_id INTEGER NOT NULL REFERENCES users(user_id),
            service TEXT NOT NULL,
            starts_at TEXT NOT NULL,
            price INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'open'
                CHECK(status IN ('open','booked','closed')),
            created_at TEXT NOT NULL
        )""")
        conn.execute("""CREATE TABLE IF NOT EXISTS bookings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            slot_id INTEGER NOT NULL REFERENCES slots(id),
            customer_id INTEGER NOT NULL REFERENCES users(user_id),
            status TEXT NOT NULL DEFAULT 'confirmed'
                CHECK(status IN ('confirmed','cancelled')),
            created_at TEXT NOT NULL,
            cancelled_at TEXT
        )""")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_slots_open ON slots(status, starts_at)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_bookings_customer ON bookings(customer_id, status)")


def register(user_id: int, username: str | None, first_name: str | None) -> None:
    with db() as conn:
        # Older versions had extra NOT NULL registration/activity columns.
        # Populate those too so an existing bot.db remains usable.
        columns = {row[1] for row in conn.execute("PRAGMA table_info(users)")}
        stamp = now_text()
        values = {"user_id": user_id, "username": username, "first_name": first_name, "joined_at": stamp}
        if "registered_at" in columns:
            values["registered_at"] = stamp
        if "last_active" in columns:
            values["last_active"] = stamp
        if "start_count" in columns:
            values["start_count"] = 1
        fields = list(values)
        assignments = [f"{name}=excluded.{name}" for name in ("username", "first_name")]
        if "last_active" in columns:
            assignments.append("last_active=excluded.last_active")
        if "start_count" in columns:
            assignments.append("start_count=users.start_count+1")
        conn.execute(
            f"INSERT INTO users({','.join(fields)}) VALUES({','.join('?' for _ in fields)}) "
            f"ON CONFLICT(user_id) DO UPDATE SET {','.join(assignments)}",
            [values[field] for field in fields],
        )
        if user_id in ADMIN_IDS:
            conn.execute("UPDATE users SET role='admin' WHERE user_id=?", (user_id,))


def is_admin(user_id: int) -> bool:
    if user_id in ADMIN_IDS:
        return True
    with db() as conn:
        row = conn.execute("SELECT role,phone FROM users WHERE user_id=?", (user_id,)).fetchone()
    return bool(row and (row["role"] == "admin" or (ADMIN_PHONE and row["phone"] == ADMIN_PHONE)))


def role_of(user_id: int) -> str:
    if is_admin(user_id):
        return "admin"
    with db() as conn:
        row = conn.execute("SELECT role FROM users WHERE user_id=?", (user_id,)).fetchone()
    return row["role"] if row else "user"


def save_contact(user_id: int, phone: str) -> None:
    digits = re.sub(r"\D", "", phone)
    with db() as conn:
        conn.execute("UPDATE users SET phone=? WHERE user_id=?", (digits, user_id))
        if ADMIN_PHONE and digits == ADMIN_PHONE:
            conn.execute("UPDATE users SET role='admin' WHERE user_id=?", (user_id,))


def add_provider(user_id: int, business_name: str) -> bool:
    with db() as conn:
        cur = conn.execute("UPDATE users SET role='provider',business_name=? WHERE user_id=?",
                           (business_name, user_id))
        return cur.rowcount == 1


def create_slot(provider_id: int, service: str, starts_at: str, price: int) -> int:
    with db() as conn:
        cur = conn.execute("INSERT INTO slots(provider_id,service,starts_at,price,created_at) VALUES(?,?,?,?,?)",
                           (provider_id, service, starts_at, price, now_text()))
        return int(cur.lastrowid)


def list_open_slots() -> list[sqlite3.Row]:
    with db() as conn:
        return conn.execute("""SELECT s.*,u.business_name FROM slots s
            JOIN users u ON u.user_id=s.provider_id
            WHERE s.status='open' AND s.starts_at>=?
            ORDER BY s.starts_at LIMIT 40""", (now_text(),)).fetchall()


def claim_slot(slot_id: int, customer_id: int) -> tuple[bool, sqlite3.Row | None, int | None]:
    """Bitta ochiq vaqtni faqat bir mijoz olishi uchun tranzaksiya bilan band qiladi."""
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        slot = conn.execute("""SELECT s.*,u.business_name FROM slots s JOIN users u ON u.user_id=s.provider_id
            WHERE s.id=? AND s.status='open' AND s.starts_at>=?""", (slot_id, now_text())).fetchone()
        if not slot:
            return False, None, None
        # The slot owner cannot reserve their own public availability.
        if slot["provider_id"] == customer_id:
            return False, None, None
        conn.execute("UPDATE slots SET status='booked' WHERE id=? AND status='open'", (slot_id,))
        cur = conn.execute("INSERT INTO bookings(slot_id,customer_id,created_at) VALUES(?,?,?)",
                           (slot_id, customer_id, now_text()))
        return True, slot, int(cur.lastrowid)


def customer_bookings(user_id: int) -> list[sqlite3.Row]:
    with db() as conn:
        return conn.execute("""SELECT b.id booking_id,s.service,s.starts_at,s.price,u.business_name
            FROM bookings b JOIN slots s ON s.id=b.slot_id JOIN users u ON u.user_id=s.provider_id
            WHERE b.customer_id=? AND b.status='confirmed' ORDER BY s.starts_at""", (user_id,)).fetchall()


def provider_bookings(provider_id: int) -> list[sqlite3.Row]:
    with db() as conn:
        return conn.execute("""SELECT b.id booking_id,b.customer_id,s.service,s.starts_at,
            u.first_name,u.username FROM bookings b JOIN slots s ON s.id=b.slot_id
            JOIN users u ON u.user_id=b.customer_id
            WHERE s.provider_id=? AND b.status='confirmed' ORDER BY s.starts_at""", (provider_id,)).fetchall()


def cancel_booking(booking_id: int, actor_id: int) -> tuple[sqlite3.Row | None, list[int]]:
    """Mijoz, tegishli xizmat ko'rsatuvchi yoki admin bekor qila oladi."""
    admin = is_admin(actor_id)
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("""SELECT b.id,b.customer_id,b.slot_id,b.status,s.provider_id,
            s.service,s.starts_at,s.status slot_status FROM bookings b
            JOIN slots s ON s.id=b.slot_id WHERE b.id=? AND b.status='confirmed'""",
                           (booking_id,)).fetchone()
        if not row or (actor_id != row["customer_id"] and actor_id != row["provider_id"] and not admin):
            return None, []
        conn.execute("UPDATE bookings SET status='cancelled',cancelled_at=? WHERE id=?",
                     (now_text(), booking_id))
        future = row["starts_at"] >= now_text()
        conn.execute("UPDATE slots SET status=? WHERE id=?",
                     ("open" if future else "closed", row["slot_id"]))
        users = [r[0] for r in conn.execute("SELECT user_id FROM users WHERE role='user'").fetchall()] if future else []
        return row, users


def close_slot(slot_id: int, provider_id: int) -> bool:
    with db() as conn:
        cur = conn.execute("UPDATE slots SET status='closed' WHERE id=? AND provider_id=? AND status='open'",
                           (slot_id, provider_id))
        return cur.rowcount == 1


router = Router()
dp = Dispatcher()


def contact_keyboard() -> ReplyKeyboardMarkup:
    return ReplyKeyboardMarkup(keyboard=[[KeyboardButton(text="Telefon raqamni yuborish", request_contact=True)]],
                               resize_keyboard=True, one_time_keyboard=True)


def web_app_keyboard() -> ReplyKeyboardMarkup | ReplyKeyboardRemove:
    if not WEB_APP_URL.startswith("https://"):
        return ReplyKeyboardRemove()
    return ReplyKeyboardMarkup(
        keyboard=[[KeyboardButton(text="🌐 NewBron Web App", web_app=WebAppInfo(url=WEB_APP_URL))]],
        resize_keyboard=True,
        is_persistent=True,
    )


def slot_message(row: sqlite3.Row) -> str:
    price = f"\n💳 Narx: {row['price']:,} so'm" if row["price"] else ""
    return (f"🏢 {html.escape(row['business_name'] or 'Tashkilot')}\n"
            f"🛠 {html.escape(row['service'])}\n🗓 {row['starts_at']}{price}")


@router.message(Command("start"))
async def start(message: Message):
    user = message.from_user
    register(user.id, user.username, user.first_name)
    if is_admin(user.id):
        await message.answer("NewBron admin paneli. Web ilova tugmasini bosing yoki /help buyrug'ini yuboring.",
                             reply_markup=web_app_keyboard())
    else:
        await message.answer(
            f"Assalomu alaykum, {html.escape(user.first_name or 'mijoz')}! NewBron xizmat bron qilish botiga xush kelibsiz.\n\n"
            "Web ilovani ochish uchun pastdagi tugmani bosing. Buyruqlar: /open, /mybookings, /help",
            reply_markup=web_app_keyboard())


@router.message(F.contact)
async def contact(message: Message):
    contact_data = message.contact
    if contact_data.user_id != message.from_user.id:
        return await message.answer("Iltimos, faqat o'zingizning telefon raqamingizni yuboring.", reply_markup=contact_keyboard())
    register(message.from_user.id, message.from_user.username, message.from_user.first_name)
    save_contact(message.from_user.id, contact_data.phone_number)
    if is_admin(message.from_user.id):
        await message.answer("Admin sifatida tasdiqlandingiz. /help buyrug'ini oching.", reply_markup=ReplyKeyboardRemove())
    else:
        await message.answer("Telefon raqamingiz saqlandi. Bo'sh vaqtlarni ko'rish uchun /open ni bosing.",
                             reply_markup=ReplyKeyboardRemove())


@router.message(Command("help"))
async def help_command(message: Message):
    role = role_of(message.from_user.id)
    lines = ["NewBron buyruqlari:", "/open — bo'sh vaqtlarni ko'rish va band qilish",
             "/mybookings — faol bronlarim", "/cancel ID — bronni bekor qilish"]
    if role == "provider":
        lines += ["/slot YYYY-MM-DD HH:MM | xizmat | narx — vaqt e'lon qilish",
                  "/provider_bookings — mijoz bronlari", "/close ID — ochiq vaqtni yopish"]
    if role == "admin":
        lines += ["/provider_add TELEGRAM_ID TASHKILOT — xizmat ko'rsatuvchi qo'shish",
                  "/cancel ID — bronni bekor qilish"]
    await message.answer("\n".join(lines))


@router.message(Command("provider_add"))
async def provider_add_command(message: Message, command: CommandObject):
    if not is_admin(message.from_user.id):
        return await message.answer("Bu buyruq faqat admin uchun.")
    args = (command.args or "").split(maxsplit=1)
    if len(args) != 2 or not args[0].isdigit() or not args[1].strip():
        return await message.answer("Foydalanish: /provider_add TELEGRAM_ID TASHKILOT_NOMI")
    provider_id = int(args[0])
    if not add_provider(provider_id, args[1].strip()):
        return await message.answer("Bu foydalanuvchi botda /start qilmagan. Avval botni ishga tushirsin.")
    await message.answer("Xizmat ko'rsatuvchi qo'shildi.")
    with contextlib.suppress(Exception):
        await message.bot.send_message(provider_id, f"Siz {html.escape(args[1].strip())} uchun xizmat ko'rsatuvchi etib tayinlandingiz. /help")


@router.message(Command("slot"))
async def slot_command(message: Message, command: CommandObject):
    if role_of(message.from_user.id) != "provider":
        return await message.answer("Bu buyruq xizmat ko'rsatuvchilar uchun.")
    parts = (command.args or "").split("|")
    if len(parts) not in (2, 3):
        return await message.answer("Foydalanish: /slot YYYY-MM-DD HH:MM | xizmat nomi | narx (ixtiyoriy)")
    try:
        starts = datetime.strptime(parts[0].strip(), "%Y-%m-%d %H:%M").replace(tzinfo=TZ)
        price = int(parts[2].strip()) if len(parts) == 3 else 0
        service = parts[1].strip()
        if not service or starts <= now() or price < 0:
            raise ValueError
    except ValueError:
        return await message.answer("Kelajakdagi sana/vaqt va 0 yoki undan katta narx kiriting. Masalan:\n/slot 2026-12-20 14:30 | Soch olish | 80000")
    slot_id = create_slot(message.from_user.id, service, starts.strftime("%Y-%m-%d %H:%M"), price)
    await message.answer(f"Bo'sh vaqt e'lon qilindi. Vaqt ID: #{slot_id}. Mijozlar /open orqali ko'radi.")


@router.message(Command("open"))
async def open_slots(message: Message):
    rows = list_open_slots()
    if not rows:
        return await message.answer("Hozircha band qilish mumkin bo'lgan bo'sh vaqt yo'q.")
    for row in rows:
        button = InlineKeyboardButton(text="✅ Band qilish", callback_data=f"claim:{row['id']}")
        await message.answer(slot_message(row), reply_markup=InlineKeyboardMarkup(inline_keyboard=[[button]]))


@router.callback_query(F.data.startswith("claim:"))
async def claim_callback(callback: CallbackQuery):
    if callback.from_user.is_bot:
        return await callback.answer("Bot foydalanuvchi bo'la olmaydi.", show_alert=True)
    register(callback.from_user.id, callback.from_user.username, callback.from_user.first_name)
    if role_of(callback.from_user.id) != "user":
        return await callback.answer("Faqat mijozlar navbat band qila oladi.", show_alert=True)
    try:
        slot_id = int(callback.data.split(":", 1)[1])
    except (ValueError, AttributeError):
        return await callback.answer("Noto'g'ri vaqt.", show_alert=True)
    won, slot, booking_id = claim_slot(slot_id, callback.from_user.id)
    if not won:
        return await callback.answer("Bu vaqtni boshqa mijoz band qildi yoki vaqt o'tib ketdi.", show_alert=True)
    await callback.answer("Bron tasdiqlandi!")
    with contextlib.suppress(Exception):
        await callback.message.edit_reply_markup(reply_markup=None)
    await callback.message.answer(f"✅ Bron tasdiqlandi! Bron ID: #{booking_id}\n{slot_message(slot)}\nBekor qilish: /cancel {booking_id}")
    with contextlib.suppress(Exception):
        await callback.bot.send_message(slot["provider_id"], f"Yangi bron #{booking_id}: {html.escape(slot['service'])}, {slot['starts_at']}. Mijoz ID: {callback.from_user.id}")


@router.message(Command("mybookings"))
async def my_bookings(message: Message):
    rows = customer_bookings(message.from_user.id)
    if not rows:
        return await message.answer("Faol bronlaringiz yo'q. Bo'sh vaqtlar: /open")
    text = "\n\n".join(f"Bron #{r['booking_id']} · {html.escape(r['business_name'] or 'Tashkilot')} · {html.escape(r['service'])} · {r['starts_at']}\nBekor qilish: /cancel {r['booking_id']}" for r in rows)
    await message.answer(text)


@router.message(Command("cancel"))
async def cancel_command(message: Message, command: CommandObject):
    value = (command.args or "").strip()
    if not value.isdigit():
        return await message.answer("Foydalanish: /cancel ID. Bron ID /mybookings da ko'rinadi.")
    booking, recipients = cancel_booking(int(value), message.from_user.id)
    if not booking:
        return await message.answer("Faol bron topilmadi yoki uni bekor qilish huquqingiz yo'q.")
    await message.answer("Bron bekor qilindi. Kelajakdagi bo'sh vaqt mijozlarga avtomatik taklif qilindi.")
    if recipients:
        text = (f"🔔 Bo'sh vaqt paydo bo'ldi!\n🛠 {html.escape(booking['service'])}\n"
                f"🗓 {booking['starts_at']}\nBirinchi bo'lib tasdiqlagan mijozga beriladi.")
        keyboard = InlineKeyboardMarkup(inline_keyboard=[[
            InlineKeyboardButton(text="✅ Shu vaqtni band qilish", callback_data=f"claim:{booking['slot_id']}")
        ]])
        for user_id in recipients:
            if user_id == message.from_user.id:
                continue
            try:
                await message.bot.send_message(user_id, text, reply_markup=keyboard)
            except TelegramForbiddenError:
                log.info("Foydalanuvchi botni bloklagan: %s", user_id)
            except Exception:
                log.exception("E'lon yuborilmadi: %s", user_id)
    if message.from_user.id != booking["provider_id"]:
        with contextlib.suppress(Exception):
            await message.bot.send_message(booking["provider_id"], f"Bron #{value} bekor qilindi. Vaqt: {booking['starts_at']}.")


@router.message(Command("provider_bookings"))
async def provider_bookings_command(message: Message):
    if role_of(message.from_user.id) != "provider":
        return await message.answer("Bu buyruq xizmat ko'rsatuvchilar uchun.")
    rows = provider_bookings(message.from_user.id)
    if not rows:
        return await message.answer("Faol bronlar yo'q.")
    lines = []
    for row in rows:
        name = html.escape(row["first_name"] or "Mijoz")
        username = f" (@{html.escape(row['username'])})" if row["username"] else ""
        lines.append(f"Bron #{row['booking_id']} · {html.escape(row['service'])} · {row['starts_at']} · {name}{username}")
    await message.answer("\n".join(lines))


@router.message(Command("close"))
async def close_command(message: Message, command: CommandObject):
    if role_of(message.from_user.id) != "provider":
        return await message.answer("Bu buyruq xizmat ko'rsatuvchilar uchun.")
    value = (command.args or "").strip()
    if not value.isdigit():
        return await message.answer("Foydalanish: /close ID")
    if close_slot(int(value), message.from_user.id):
        await message.answer("Bo'sh vaqt yopildi va endi band qilib bo'lmaydi.")
    else:
        await message.answer("Ochiq vaqt topilmadi yoki u sizga tegishli emas.")


@router.message(Command("admin"))
async def admin_command(message: Message):
    if not is_admin(message.from_user.id):
        return await message.answer("Bu bo'lim faqat admin uchun.")
    with db() as conn:
        providers = conn.execute("SELECT COUNT(*) FROM users WHERE role='provider'").fetchone()[0]
        users = conn.execute("SELECT COUNT(*) FROM users WHERE role='user'").fetchone()[0]
        active = conn.execute("SELECT COUNT(*) FROM bookings WHERE status='confirmed'").fetchone()[0]
        available = conn.execute("SELECT COUNT(*) FROM slots WHERE status='open' AND starts_at>=?", (now_text(),)).fetchone()[0]
    await message.answer(f"NewBron admin paneli\n\nMijozlar: {users}\nXizmat ko'rsatuvchilar: {providers}\nFaol bronlar: {active}\nOchiq vaqtlar: {available}\n\n/provider_add TELEGRAM_ID TASHKILOT")


@dp.errors()
async def on_error(event: ErrorEvent) -> bool:
    log.exception("Botdagi xatolik: %s", event.exception)
    return True


dp.include_router(router)


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    from webapp import init_webapp
    init_webapp()
    bot = None
    polling_task = None
    if BOT_TOKEN and os.getenv("RUN_TELEGRAM_BOT", "1") != "0":
        bot = Bot(BOT_TOKEN, default=DefaultBotProperties(parse_mode=ParseMode.HTML))
        app.state.bot = bot
        if WEB_APP_URL.startswith("https://"):
            try:
                await bot.set_chat_menu_button(
                    menu_button=MenuButtonWebApp(text="NewBron", web_app=WebAppInfo(url=WEB_APP_URL))
                )
                log.info("Telegram Web App menyusi o'rnatildi: %s", WEB_APP_URL)
            except Exception:
                log.exception("Telegram Web App menyusini o'rnatib bo'lmadi")
        elif WEB_APP_URL:
            log.warning("WEB_APP_URL HTTPS bo'lishi kerak; Telegram Web App tugmasi berilmadi")
        if WEBHOOK_URL:
            await bot.set_webhook(url=f"{WEBHOOK_URL}{WEBHOOK_PATH}", secret_token=WEBHOOK_SECRET or None,
                                  allowed_updates=dp.resolve_used_update_types())
            log.info("Webhook ishga tushdi: %s%s", WEBHOOK_URL, WEBHOOK_PATH)
        else:
            await bot.delete_webhook()
            polling_task = asyncio.create_task(dp.start_polling(bot, handle_signals=False))
            log.info("Polling ishga tushdi")
    else:
        log.info("Telegram bot polling o'chirilgan; web ilova ishlaydi")
    try:
        yield
    finally:
        if polling_task:
            polling_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await polling_task
        if bot:
            await bot.session.close()


app = FastAPI(title="NewBron", lifespan=lifespan)
from webapp import router as web_router

app.include_router(web_router)


@app.get("/health")
async def health():
    return {"ok": True}


@app.post(WEBHOOK_PATH)
async def telegram_webhook(request: Request, x_telegram_bot_api_secret_token: str | None = Header(default=None)):
    if WEBHOOK_SECRET and x_telegram_bot_api_secret_token != WEBHOOK_SECRET:
        raise HTTPException(status_code=403, detail="Forbidden")
    bot: Bot = request.app.state.bot
    update = Update.model_validate(await request.json(), context={"bot": bot})
    await dp.feed_update(bot, update)
    return {"ok": True}


@app.get("/api/stats")
async def api_stats(x_admin_token: str | None = Header(default=None)):
    if not ADMIN_API_TOKEN or x_admin_token != ADMIN_API_TOKEN:
        raise HTTPException(status_code=403, detail="Forbidden")
    with db() as conn:
        return {
            "users": conn.execute("SELECT COUNT(*) FROM users WHERE role='user'").fetchone()[0],
            "providers": conn.execute("SELECT COUNT(*) FROM users WHERE role='provider'").fetchone()[0],
            "active_bookings": conn.execute("SELECT COUNT(*) FROM bookings WHERE status='confirmed'").fetchone()[0],
            "open_slots": conn.execute("SELECT COUNT(*) FROM slots WHERE status='open' AND starts_at>=?", (now_text(),)).fetchone()[0],
        }


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=int(os.getenv("PORT", "8000")))
