#!/usr/bin/env python3
"""
Telegram Bot Factory — BITTA FAYLDA.

Ishga tushirish:
    pip install "aiogram>=3.13,<4" "aiosqlite>=0.20" "cryptography>=42" "python-dotenv>=1.0"
    python bot_factory.py --genkey         # FERNET_KEY yaratish
    # .env faylini to'ldiring (pastdagi namunaga qarang), keyin:
    python bot_factory.py

.env namunasi:
    MAIN_BOT_TOKEN=123456789:AAH...
    ADMIN_IDS=111111111,222222222
    FERNET_KEY=<--genkey chiqargan kalit>
    DATA_DIR=./data
    LOG_DIR=./logs
    LOG_LEVEL=INFO
    DEFAULT_WELCOME=Assalomu alaykum! Botimizga xush kelibsiz.

DIQQAT: FERNET_KEY va data/ papkasini zaxiralang — kalitsiz tokenlarni tiklab bo'lmaydi.
"""
from __future__ import annotations

import asyncio
import html
import logging
import os
import re
import shutil
import signal
import sqlite3
import sys
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Awaitable, Callable

import aiosqlite
from aiohttp import web
from aiogram import BaseMiddleware, Bot, Dispatcher, F, Router
from aiogram.client.default import DefaultBotProperties
from aiogram.enums import ParseMode
from aiogram.exceptions import (
    TelegramAPIError,
    TelegramBadRequest,
    TelegramNetworkError,
    TelegramUnauthorizedError,
)
from aiogram.filters import Command, CommandObject, CommandStart, Filter
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.fsm.storage.memory import MemoryStorage
from aiogram.types import (
    BotCommand,
    BotCommandScopeChat,
    BotCommandScopeDefault,
    CallbackQuery,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    LinkPreviewOptions,
    Message,
    TelegramObject,
    User,
)
from aiogram.types.error_event import ErrorEvent
from aiogram.utils.token import TokenValidationError
from cryptography.fernet import Fernet, InvalidToken
from dotenv import load_dotenv

log = logging.getLogger("botfactory")

MAIN_KEY = 0            # asosiy botning ichki kaliti (yaratilganlarda tg_id ishlatiladi)
HEALTH_INTERVAL = 120   # soniya: token bekor qilinmaganini tekshirish
STOP_TIMEOUT = 15       # soniya: to'xtatishni kutish


# =============================================================================
# 1. SOZLAMALAR
# =============================================================================
class ConfigError(RuntimeError):
    pass


@dataclass(frozen=True)
class Settings:
    main_token: str
    admin_ids: frozenset[int]
    fernet_key: str
    data_dir: Path
    log_dir: Path
    log_level: str
    default_welcome: str

    @classmethod
    def load(cls) -> "Settings":
        load_dotenv()
        main_token = os.getenv("MAIN_BOT_TOKEN", "").strip()
        if not main_token:
            raise ConfigError("MAIN_BOT_TOKEN .env faylida ko'rsatilmagan.")
        raw = os.getenv("ADMIN_IDS", "").replace(" ", "")
        try:
            admin_ids = frozenset(int(x) for x in raw.split(",") if x)
        except ValueError as exc:
            raise ConfigError("ADMIN_IDS faqat vergul bilan ajratilgan raqamlar bo'lsin.") from exc
        if not admin_ids:
            raise ConfigError("Kamida bitta ADMIN_IDS ko'rsating.")
        key = os.getenv("FERNET_KEY", "").strip()
        if not key:
            raise ConfigError("FERNET_KEY yo'q. Yaratish: python bot_factory.py --genkey")
        return cls(
            main_token=main_token,
            admin_ids=admin_ids,
            fernet_key=key,
            data_dir=Path(os.getenv("DATA_DIR", "./data")).resolve(),
            log_dir=Path(os.getenv("LOG_DIR", "./logs")).resolve(),
            log_level=os.getenv("LOG_LEVEL", "INFO").upper(),
            default_welcome=os.getenv("DEFAULT_WELCOME", "Assalomu alaykum! Botimizga xush kelibsiz."),
        )


# =============================================================================
# 2. XAVFSIZLIK: shifrlash, token tekshirish, log redaksiyasi
# =============================================================================
_TOKEN_BODY = r"\d{5,15}:[A-Za-z0-9_-]{30,60}"
_TOKEN_FULL_RE = re.compile(rf"^{_TOKEN_BODY}$")
_TOKEN_ANY_RE = re.compile(_TOKEN_BODY)


class SecurityError(Exception):
    pass


def is_valid_token_format(token: str) -> bool:
    return bool(_TOKEN_FULL_RE.match(token))


def redact(text: str) -> str:
    return _TOKEN_ANY_RE.sub(lambda m: m.group(0).split(":", 1)[0] + ":***", text)


class TokenCipher:
    def __init__(self, key: str) -> None:
        try:
            self._f = Fernet(key.encode())
        except (ValueError, TypeError) as exc:
            raise ValueError("FERNET_KEY noto'g'ri. Yangisini yarating: python bot_factory.py --genkey") from exc

    def encrypt(self, token: str) -> str:
        return self._f.encrypt(token.encode()).decode()

    def decrypt(self, value: str) -> str:
        try:
            return self._f.decrypt(value.encode()).decode()
        except InvalidToken as exc:
            raise SecurityError("Tokenni deshifrlab bo'lmadi (FERNET_KEY o'zgargan bo'lishi mumkin).") from exc


# =============================================================================
# 3. LOGGING (tokenlar hech qachon yozilmaydi)
# =============================================================================
class RedactingFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        return redact(super().format(record))


def setup_logging(level: str, log_dir: Path) -> None:
    log_dir.mkdir(parents=True, exist_ok=True)
    fmt = RedactingFormatter("%(asctime)s | %(levelname)-8s | %(name)s | %(message)s")
    console = logging.StreamHandler(sys.stdout)
    console.setFormatter(fmt)
    fileh = RotatingFileHandler(log_dir / "botfactory.log", maxBytes=5 * 1024 * 1024,
                                backupCount=5, encoding="utf-8")
    fileh.setFormatter(fmt)
    root = logging.getLogger()
    root.handlers.clear()
    root.setLevel(level)
    root.addHandler(console)
    root.addHandler(fileh)
    logging.getLogger("aiogram.event").setLevel(logging.WARNING)


# =============================================================================
# 4. XATOLAR VA UMUMIY TURLAR
# =============================================================================
class BotAddError(Exception):
    """Foydalanuvchiga ko'rsatiladigan xato."""


class BotNotFoundError(Exception):
    pass


class DuplicateBotError(Exception):
    pass


class BotState(str, Enum):
    STARTING = "starting"
    RUNNING = "running"
    STOPPED = "stopped"
    CRASHED = "crashed"
    INVALID_TOKEN = "invalid_token"


# =============================================================================
# 5. MA'LUMOTLAR BAZASI
# =============================================================================
_BOT_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    user_id INTEGER PRIMARY KEY, username TEXT, first_name TEXT,
    first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, updates INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS movies (
    code TEXT PRIMARY KEY, file_id TEXT NOT NULL, file_type TEXT NOT NULL,
    title TEXT NOT NULL, added_at INTEGER NOT NULL, views INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS channels (
    chat_id INTEGER PRIMARY KEY, title TEXT NOT NULL, link TEXT NOT NULL, added_at INTEGER NOT NULL
);
"""


class BotDB:
    """Har bir bot uchun ALOHIDA fayl: data/bots/<id>/bot.db"""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)

    @asynccontextmanager
    async def _conn(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        async with aiosqlite.connect(str(self.path)) as db:
            db.row_factory = aiosqlite.Row
            yield db

    async def init(self) -> None:
        async with self._conn() as db:
            await db.execute("PRAGMA journal_mode=WAL")
            await db.executescript(_BOT_SCHEMA)
            await db.commit()

    async def touch_user(self, user_id: int, username: str | None, first_name: str | None) -> None:
        now = int(time.time())
        async with self._conn() as db:
            await db.execute(
                """INSERT INTO users (user_id, username, first_name, first_seen, last_seen, updates)
                   VALUES (?, ?, ?, ?, ?, 1)
                   ON CONFLICT(user_id) DO UPDATE SET username = excluded.username,
                   first_name = excluded.first_name, last_seen = excluded.last_seen,
                   updates = users.updates + 1""",
                (user_id, username, first_name, now, now),
            )
            await db.commit()

    async def count_users(self) -> int:
        if not self.path.exists():
            return 0
        async with self._conn() as db:
            try:
                async with db.execute("SELECT COUNT(*) AS c FROM users") as cur:
                    row = await cur.fetchone()
                    return int(row["c"]) if row else 0
            except aiosqlite.OperationalError:
                return 0

    # ---- kinolar
    async def add_movie(self, code: str, file_id: str, file_type: str, title: str) -> bool:
        """Qo'shilsa True, kod band bo'lsa False."""
        try:
            async with self._conn() as db:
                await db.execute(
                    "INSERT INTO movies (code, file_id, file_type, title, added_at) VALUES (?, ?, ?, ?, ?)",
                    (code, file_id, file_type, title, int(time.time())),
                )
                await db.commit()
            return True
        except sqlite3.IntegrityError:
            return False

    async def get_movie(self, code: str) -> dict | None:
        async with self._conn() as db:
            async with db.execute("SELECT * FROM movies WHERE code = ?", (code,)) as cur:
                row = await cur.fetchone()
        return dict(row) if row else None

    async def add_view(self, code: str) -> None:
        async with self._conn() as db:
            await db.execute("UPDATE movies SET views = views + 1 WHERE code = ?", (code,))
            await db.commit()

    # ---- majburiy obuna kanallari
    async def add_channel(self, chat_id: int, title: str, link: str) -> None:
        async with self._conn() as db:
            await db.execute(
                "INSERT INTO channels (chat_id, title, link, added_at) VALUES (?, ?, ?, ?)"
                " ON CONFLICT(chat_id) DO UPDATE SET title = excluded.title, link = excluded.link",
                (chat_id, title, link, int(time.time())),
            )
            await db.commit()

    async def delete_channel(self, chat_id: int) -> bool:
        async with self._conn() as db:
            cur = await db.execute("DELETE FROM channels WHERE chat_id = ?", (chat_id,))
            await db.commit()
            return cur.rowcount > 0

    async def list_channels(self) -> list[dict]:
        if not self.path.exists():
            return []
        async with self._conn() as db:
            async with db.execute("SELECT chat_id, title, link FROM channels ORDER BY added_at") as cur:
                return [dict(r) for r in await cur.fetchall()]

    async def delete_movie(self, code: str) -> bool:
        async with self._conn() as db:
            cur = await db.execute("DELETE FROM movies WHERE code = ?", (code,))
            await db.commit()
            return cur.rowcount > 0

    async def list_movies(self, limit: int = 40) -> tuple[int, list[dict]]:
        async with self._conn() as db:
            async with db.execute("SELECT COUNT(*) AS c FROM movies") as cur:
                total = int((await cur.fetchone())["c"])
            async with db.execute(
                "SELECT code, title, views FROM movies ORDER BY added_at DESC LIMIT ?", (limit,)
            ) as cur:
                rows = [dict(r) for r in await cur.fetchall()]
        return total, rows


_FACTORY_SCHEMA = """
CREATE TABLE IF NOT EXISTS bots (
    tg_id INTEGER PRIMARY KEY, username TEXT NOT NULL, name TEXT NOT NULL,
    token_enc TEXT NOT NULL, owner_id INTEGER NOT NULL,
    desired_state TEXT NOT NULL DEFAULT 'running', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (
    bot_key INTEGER NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL,
    PRIMARY KEY (bot_key, key)
);
"""


@dataclass(frozen=True)
class BotRecord:
    tg_id: int
    username: str
    name: str
    token_enc: str = field(repr=False)
    owner_id: int
    desired_state: str
    created_at: str


class FactoryDB:
    """Markaziy baza: botlar (shifrlangan tokenlar) va individual sozlamalar."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)

    @asynccontextmanager
    async def _conn(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        async with aiosqlite.connect(str(self.path)) as db:
            db.row_factory = aiosqlite.Row
            yield db

    async def init(self) -> None:
        async with self._conn() as db:
            await db.execute("PRAGMA journal_mode=WAL")
            await db.executescript(_FACTORY_SCHEMA)
            await db.commit()

    async def add_bot(self, *, tg_id: int, username: str, name: str, token_enc: str, owner_id: int) -> BotRecord:
        created = datetime.now(timezone.utc).isoformat(timespec="seconds")
        try:
            async with self._conn() as db:
                await db.execute(
                    "INSERT INTO bots (tg_id, username, name, token_enc, owner_id, desired_state, created_at)"
                    " VALUES (?, ?, ?, ?, ?, 'running', ?)",
                    (tg_id, username, name, token_enc, owner_id, created),
                )
                await db.commit()
        except sqlite3.IntegrityError as exc:
            raise DuplicateBotError(str(tg_id)) from exc
        return BotRecord(tg_id, username, name, token_enc, owner_id, "running", created)

    async def get_bot(self, tg_id: int) -> BotRecord | None:
        async with self._conn() as db:
            async with db.execute("SELECT * FROM bots WHERE tg_id = ?", (tg_id,)) as cur:
                row = await cur.fetchone()
        return BotRecord(**dict(row)) if row else None

    async def list_bots(self) -> list[BotRecord]:
        async with self._conn() as db:
            async with db.execute("SELECT * FROM bots ORDER BY created_at, tg_id") as cur:
                rows = await cur.fetchall()
        return [BotRecord(**dict(r)) for r in rows]

    async def set_desired_state(self, tg_id: int, state: str) -> None:
        async with self._conn() as db:
            await db.execute("UPDATE bots SET desired_state = ? WHERE tg_id = ?", (state, tg_id))
            await db.commit()

    async def update_username(self, tg_id: int, username: str) -> None:
        async with self._conn() as db:
            await db.execute("UPDATE bots SET username = ? WHERE tg_id = ?", (username, tg_id))
            await db.commit()

    async def delete_bot(self, tg_id: int) -> None:
        async with self._conn() as db:
            await db.execute("DELETE FROM bots WHERE tg_id = ?", (tg_id,))
            await db.execute("DELETE FROM settings WHERE bot_key = ?", (tg_id,))
            await db.commit()

    async def get_setting(self, bot_key: int, key: str) -> str | None:
        async with self._conn() as db:
            async with db.execute("SELECT value FROM settings WHERE bot_key = ? AND key = ?",
                                  (bot_key, key)) as cur:
                row = await cur.fetchone()
        return row["value"] if row else None

    async def set_setting(self, bot_key: int, key: str, value: str) -> None:
        async with self._conn() as db:
            await db.execute(
                "INSERT INTO settings (bot_key, key, value) VALUES (?, ?, ?)"
                " ON CONFLICT(bot_key, key) DO UPDATE SET value = excluded.value",
                (bot_key, key, value),
            )
            await db.commit()


# =============================================================================
# 6. KONTEKST TURLARI
# =============================================================================
@dataclass
class BotContext:
    key: int
    username: str
    owner_id: int | None
    bot_db: BotDB


@dataclass
class BotInfo:
    record: BotRecord
    state: BotState
    last_error: str | None
    restarts: int
    users: int | None = None


@dataclass
class FactoryStats:
    total: int
    running: int
    stopped: int
    crashed: int
    users_total: int


# =============================================================================
# 7. MATNLAR VA TUGMALAR
# =============================================================================
STATE_LABEL = {
    BotState.RUNNING: "🟢 Ishlayapti",
    BotState.STARTING: "🟡 Ishga tushmoqda",
    BotState.STOPPED: "🔴 To'xtagan",
    BotState.CRASHED: "🟠 Xatolik (qayta uriniladi)",
    BotState.INVALID_TOKEN: "⛔ Token yaroqsiz",
}
STATE_EMOJI = {k: v.split(" ")[0] for k, v in STATE_LABEL.items()}

T_ADMIN_ONLY = "⛔ Bu buyruq faqat administrator uchun."
T_STALE = "⛔ Ruxsat yo'q yoki tugma eskirgan."
T_FALLBACK = "🎬 Kino kodini matn ko'rinishida yuboring. Yordam: /help"
T_PANEL = "🛠 <b>Admin panel</b>\nKerakli amalni tanlang:"
T_CANCELLED = "❎ Bekor qilindi."
T_NOTHING = "Bekor qilinadigan amal yo'q."
T_CHECKING = "⏳ Token tekshirilmoqda..."
T_ASK_TOKEN = (
    "🔑 <b>Yangi bot qo'shish</b>\n\n"
    "1. @BotFather da <code>/newbot</code> orqali bot yarating.\n"
    "2. Berilgan <b>tokenni</b> shu yerga yuboring.\n\n"
    "Xavfsizlik uchun token xabari avtomatik o'chiriladi.\nBekor qilish: /cancel"
)
T_HELP_USER = "ℹ️ <b>Yordam</b>\n\n🎬 Kino kodini yuboring — bot kinoni yuboradi.\n/start — bosh menyu\n/help — yordam"
T_HELP_ADMIN = (
    "ℹ️ <b>Yordam (administrator)</b>\n\n"
    "/start — bosh menyu\n/newbot — yangi bot yaratish\n/mybots — botlar ro'yxati va boshqaruv\n"
    "/deletebot — botni o'chirish\n/stats — statistika\n"
    "/setwelcome &lt;matn&gt; — shu botning salomlashuv matni\n"
    "/addmovie — kino qo'shish\n/delmovie &lt;kod&gt; — kinoni o'chirish\n/movies — kinolar ro'yxati\n"
    "/addchannel — majburiy obuna kanali\n/delchannel — kanalni o'chirish\n/channels — kanallar ro'yxati\n"
    "/cancel — amalni bekor qilish\n/help — yordam"
)
T_ADDMOVIE_VIDEO = "🎬 <b>Kino qo'shish</b>\n\nKino faylini (video yoki hujjat) yuboring.\nBekor qilish: /cancel"
T_ADDMOVIE_NEED_FILE = "Iltimos, video yoki fayl yuboring. Bekor qilish: /cancel"
T_ADDMOVIE_INFO = (
    "🔑 Endi <b>kod</b> va <b>nom</b>ni bitta xabarda yuboring.\n"
    "Namuna: <code>101 Titanik</code>\n"
    "Kod: harf, raqam, _ yoki - (32 belgigacha). Nom ixtiyoriy.\nBekor qilish: /cancel"
)
T_ADDMOVIE_NEED_INFO = "Kod va nomni matn ko'rinishida yuboring. Namuna: <code>101 Titanik</code>"
T_BAD_CODE = "❌ Kod noto'g'ri. Faqat harf, raqam, _ va - ishlating (32 belgigacha)."
T_CODE_TAKEN = "❌ Bu kod band. Boshqa kod yuboring yoki /cancel."
T_NO_MOVIES = "Hali kino qo'shilmagan. /addmovie orqali qo'shing."
T_MOVIE_NOT_FOUND = "❌ Bunday kodli kino topilmadi. Kodni tekshirib, qayta yuboring."
T_MOVIE_SEND_FAIL = "⚠️ Kinoni yuborib bo'lmadi. Keyinroq urinib ko'ring."
T_SUBSCRIBE = "📢 Kinoni olish uchun quyidagi kanal(lar)ga obuna bo'ling, so'ng «✅ Tekshirish» tugmasini bosing."
T_SUBSCRIBE_FAIL = "❌ Siz hali hamma kanalga obuna bo'lmadingiz."
T_ADDCHANNEL_USAGE = (
    "Foydalanish:\n<code>/addchannel @kanal_username</code>\n"
    "Yopiq kanal uchun:\n<code>/addchannel -1001234567890 https://t.me/+taklifhavolasi</code>\n\n"
    "Bot shu kanalda <b>administrator</b> bo'lishi shart."
)
T_DELCHANNEL_USAGE = "Foydalanish: <code>/delchannel @kanal_username</code> yoki <code>/delchannel -1001234567890</code>"
T_CHANNEL_NOT_FOUND = "❌ Kanal topilmadi. Username yoki ID ni tekshiring."
T_CHANNEL_BAD_TYPE = "❌ Bu kanal (yoki guruh) emas."
T_BOT_NOT_ADMIN = "❌ Bot bu kanalda administrator emas. Avval botni kanalga administrator qilib qo'shing, keyin qayta urinib ko'ring."
T_NEED_LINK = "❌ Yopiq kanal uchun taklif havolasi kerak:\n<code>/addchannel -100... https://t.me/+...</code>"
T_CHANNEL_LIMIT = "❌ Kanallar soni chegaraga yetdi (10 ta). Avval ortiqchasini /delchannel bilan o'chiring."
T_NO_CHANNELS = "Majburiy obuna kanallari yo'q. /addchannel orqali qo'shing."
T_SETWELCOME_USAGE = "Foydalanish: <code>/setwelcome Salomlashuv matni</code> (1000 belgigacha)"
T_SETWELCOME_OK = "✅ Salomlashuv matni yangilandi."


def t_success(rec: BotRecord) -> str:
    u = html.escape(rec.username)
    return ("✅ <b>Bot qo'shildi va ishga tushirilmoqda!</b>\n\n"
            f"🤖 Nomi: {html.escape(rec.name)}\n🔗 Username: @{u}\n📎 Havola: https://t.me/{u}")


def _counts(infos: list[BotInfo]) -> tuple[int, int, int]:
    run = sum(1 for i in infos if i.state in (BotState.RUNNING, BotState.STARTING))
    crash = sum(1 for i in infos if i.state is BotState.CRASHED)
    return run, len(infos) - run - crash, crash


def t_list(infos: list[BotInfo], delete_mode: bool = False) -> str:
    if not infos:
        return "Hali bot qo'shilmagan. /newbot orqali qo'shing."
    run, stop, crash = _counts(infos)
    head = "🗑 <b>O'chiriladigan botni tanlang</b>" if delete_mode else "🤖 <b>Botlar ro'yxati</b>"
    return f"{head}\n\nJami: {len(infos)} | 🟢 {run} | 🔴 {stop} | 🟠 {crash}"


def t_detail(info: BotInfo) -> str:
    r = info.record
    u = html.escape(r.username)
    lines = [
        f"🤖 <b>{html.escape(r.name)}</b>",
        f"🔗 @{u} — https://t.me/{u}",
        f"📌 Holat: {STATE_LABEL[info.state]}",
        f"👤 Egasi (ID): <code>{r.owner_id}</code>",
        f"📅 Qo'shilgan: {html.escape(r.created_at)}",
        f"👥 Foydalanuvchilar: {info.users if info.users is not None else '—'}",
        f"🔁 Qayta urinishlar: {info.restarts}",
    ]
    if info.last_error:
        lines.append(f"⚠️ Oxirgi xato: <code>{html.escape(info.last_error)}</code>")
    return "\n".join(lines)


def t_stats(s: FactoryStats) -> str:
    return ("📊 <b>Statistika</b>\n\n"
            f"Jami botlar: <b>{s.total}</b>\n🟢 Ishlayotgan: <b>{s.running}</b>\n"
            f"🔴 To'xtagan: <b>{s.stopped}</b>\n🟠 Xatolikda: <b>{s.crashed}</b>\n"
            f"👥 Foydalanuvchilar (botlar bo'yicha yig'indi): <b>{s.users_total}</b>")


def t_confirm_delete(info: BotInfo) -> str:
    return (f"⚠️ <b>@{html.escape(info.record.username)}</b> botini tizimdan o'chirasizmi?\n\n"
            "Token, sozlamalar va bot ma'lumotlari o'chadi. Bu amalni qaytarib bo'lmaydi.")


def _b(text: str, data: str) -> InlineKeyboardButton:
    return InlineKeyboardButton(text=text, callback_data=data)


def kb_main() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(inline_keyboard=[
        [_b("➕ Yangi bot", "menu:newbot")],
        [_b("🤖 Botlarim", "menu:mybots"), _b("📊 Statistika", "menu:stats")],
    ])


def kb_back() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(inline_keyboard=[[_b("⬅️ Orqaga", "menu:mybots")]])


def kb_list(infos: list[BotInfo], delete_mode: bool = False) -> InlineKeyboardMarkup:
    rows = []
    for i in infos:
        if delete_mode:
            rows.append([_b(f"🗑 @{i.record.username}", f"del:ask:{i.record.tg_id}")])
        else:
            rows.append([_b(f"{STATE_EMOJI[i.state]} @{i.record.username}", f"bot:{i.record.tg_id}")])
    rows.append([_b("🔄 Yangilash", "menu:deletebot" if delete_mode else "menu:mybots")])
    return InlineKeyboardMarkup(inline_keyboard=rows)


def kb_detail(info: BotInfo) -> InlineKeyboardMarkup:
    tg = info.record.tg_id
    if info.state in (BotState.RUNNING, BotState.STARTING):
        first = [_b("⏹ To'xtatish", f"act:stop:{tg}"), _b("🔄 Qayta ishga tushirish", f"act:restart:{tg}")]
    else:
        first = [_b("▶️ Ishga tushirish", f"act:start:{tg}")]
    return InlineKeyboardMarkup(inline_keyboard=[
        first, [_b("🗑 O'chirish", f"del:ask:{tg}")],
        [_b("🔄 Yangilash", f"bot:{tg}"), _b("⬅️ Orqaga", "menu:mybots")],
    ])


def kb_confirm_delete(tg: int) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(inline_keyboard=[[_b("✅ Ha, o'chirish", f"del:yes:{tg}"),
                                                  _b("❌ Yo'q", f"bot:{tg}")]])


# =============================================================================
# 8. HANDLERLAR (har bir bot nusxasi uchun BIR XIL; routerlar har safar qayta yaratiladi)
# =============================================================================
NO_PREVIEW = LinkPreviewOptions(is_disabled=True)


class NewBot(StatesGroup):
    waiting_token = State()


class AddMovie(StatesGroup):
    waiting_video = State()
    waiting_info = State()


MOVIE_CODE_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
CHANNEL_REF_RE = re.compile(r"^(@[A-Za-z][A-Za-z0-9_]{3,}|-100\d{5,})$")
MAX_CHANNELS = 10


class IsAdmin(Filter):
    def __init__(self, admin_ids: frozenset[int]) -> None:
        self.admin_ids = admin_ids

    async def __call__(self, event: TelegramObject) -> bool:
        user = getattr(event, "from_user", None)
        return bool(user and user.id in self.admin_ids)


class UserTrackingMiddleware(BaseMiddleware):
    """Foydalanuvchini shu botning O'Z bazasiga yozadi."""

    def __init__(self, bot_db: BotDB) -> None:
        self.bot_db = bot_db

    async def __call__(self, handler: Callable[[TelegramObject, dict[str, Any]], Awaitable[Any]],
                       event: TelegramObject, data: dict[str, Any]) -> Any:
        user = data.get("event_from_user")
        if user is not None and not user.is_bot:
            try:
                await self.bot_db.touch_user(user.id, user.username, user.first_name)
            except Exception:
                log.exception("Foydalanuvchini saqlab bo'lmadi")
        return await handler(event, data)


async def on_error(event: ErrorEvent) -> bool:
    log.error("Handlerda xatolik: %s", type(event.exception).__name__, exc_info=event.exception)
    upd = event.update
    try:
        if upd.callback_query:
            await upd.callback_query.answer("⚠️ Xatolik yuz berdi.", show_alert=True)
        elif upd.message:
            await upd.message.answer("⚠️ Kutilmagan xatolik yuz berdi. Keyinroq urinib ko'ring.")
    except Exception:
        pass
    return True


async def _edit(msg: Message, text: str, markup: InlineKeyboardMarkup | None) -> None:
    try:
        await msg.edit_text(text, reply_markup=markup, link_preview_options=NO_PREVIEW)
    except TelegramBadRequest as exc:
        if "message is not modified" not in str(exc):
            raise


async def _list_view(manager: "BotManager", delete_mode: bool = False):
    infos = await manager.snapshot()
    return t_list(infos, delete_mode), (kb_list(infos, delete_mode) if infos else None)


async def _detail_view(manager: "BotManager", tg_id: int):
    info = await manager.get_info(tg_id)
    return None if info is None else (t_detail(info), kb_detail(info))


async def missing_channels(bot: Bot, user_id: int, channels: list[dict]) -> list[dict]:
    """Foydalanuvchi obuna bo'lmagan kanallar. Tekshirib bo'lmasa (bot admin emas) — o'tkazib yuboriladi."""
    missing = []
    for ch in channels:
        try:
            member = await bot.get_chat_member(ch["chat_id"], user_id)
        except TelegramAPIError as exc:
            log.warning("Obunani tekshirib bo'lmadi (%s): %s", ch["chat_id"], type(exc).__name__)
            continue
        status = getattr(member.status, "value", member.status)
        if status in ("left", "kicked") or (status == "restricted" and not getattr(member, "is_member", True)):
            missing.append(ch)
    return missing


def kb_subscribe(missing: list[dict], code: str) -> InlineKeyboardMarkup:
    rows = [[InlineKeyboardButton(text=f"📢 {ch['title'][:30]}", url=ch["link"])] for ch in missing]
    rows.append([_b("✅ Tekshirish", f"sub:check:{code}")])
    return InlineKeyboardMarkup(inline_keyboard=rows)


async def deliver_movie(bot: Bot, chat_id: int, movie: dict, bot_db: BotDB) -> bool:
    caption = f"🎬 <b>{html.escape(movie['title'])}</b>"
    try:
        if movie["file_type"] == "video":
            await bot.send_video(chat_id, movie["file_id"], caption=caption)
        else:
            await bot.send_document(chat_id, movie["file_id"], caption=caption)
    except TelegramAPIError:
        log.exception("Kinoni yuborib bo'lmadi (kod=%s)", movie["code"])
        return False
    await bot_db.add_view(movie["code"])
    return True


def create_factory_router(admin_ids: frozenset[int]) -> Router:
    """Admin handlerlari: /newbot /mybots /deletebot /stats + tugmalar."""
    r = Router(name="factory")
    admin = IsAdmin(admin_ids)
    r.message.filter(admin)
    r.callback_query.filter(admin)

    async def ask_token(msg: Message, state: FSMContext) -> None:
        await state.set_state(NewBot.waiting_token)
        await msg.answer(T_ASK_TOKEN)

    @r.message(Command("newbot"))
    async def cmd_newbot(message: Message, state: FSMContext):
        await ask_token(message, state)

    @r.message(Command("cancel"))
    async def cmd_cancel(message: Message, state: FSMContext):
        had = await state.get_state()
        await state.clear()
        await message.answer(T_CANCELLED if had else T_NOTHING)

    @r.message(NewBot.waiting_token, F.text, ~F.text.startswith("/"))
    async def got_token(message: Message, state: FSMContext, manager: "BotManager"):
        token = message.text.strip()
        try:  # tokenli xabarni darhol o'chiramiz
            await message.delete()
        except TelegramAPIError:
            pass
        wait = await message.answer(T_CHECKING)
        try:
            rec = await manager.add_bot(token, owner_id=message.from_user.id)
        except BotAddError as exc:
            await wait.edit_text(f"❌ {html.escape(str(exc))}\n\nQayta yuboring yoki /cancel.")
            return
        await state.clear()
        await wait.edit_text(t_success(rec), link_preview_options=NO_PREVIEW)

    @r.message(Command("mybots"))
    async def cmd_mybots(message: Message, manager: "BotManager"):
        text, markup = await _list_view(manager)
        await message.answer(text, reply_markup=markup)

    @r.message(Command("deletebot"))
    async def cmd_deletebot(message: Message, manager: "BotManager"):
        text, markup = await _list_view(manager, delete_mode=True)
        await message.answer(text, reply_markup=markup)

    @r.message(Command("stats"))
    async def cmd_stats(message: Message, manager: "BotManager"):
        await message.answer(t_stats(await manager.stats()))

    @r.callback_query(F.data.startswith("menu:"))
    async def on_menu(call: CallbackQuery, state: FSMContext, manager: "BotManager"):
        action = call.data.split(":", 1)[1]
        await call.answer()
        msg = call.message
        if not isinstance(msg, Message):
            return
        if action == "newbot":
            await ask_token(msg, state)
        elif action == "mybots":
            text, markup = await _list_view(manager)
            await _edit(msg, text, markup)
        elif action == "deletebot":
            text, markup = await _list_view(manager, delete_mode=True)
            await _edit(msg, text, markup)
        elif action == "stats":
            await _edit(msg, t_stats(await manager.stats()), kb_back())

    @r.callback_query(F.data.regexp(r"^bot:\d+$"))
    async def on_bot(call: CallbackQuery, manager: "BotManager"):
        view = await _detail_view(manager, int(call.data.split(":")[1]))
        if view is None:
            await call.answer("Bot topilmadi.", show_alert=True)
            return
        await call.answer()
        if isinstance(call.message, Message):
            await _edit(call.message, *view)

    @r.callback_query(F.data.regexp(r"^act:(start|stop|restart):\d+$"))
    async def on_action(call: CallbackQuery, manager: "BotManager"):
        _, action, raw = call.data.split(":")
        tg_id = int(raw)
        func = {"start": manager.start_bot, "stop": manager.stop_bot, "restart": manager.restart_bot}[action]
        manager.spawn(func(tg_id), name=f"{action}-{tg_id}")  # fonda: o'zini to'xtatganda deadlock yo'q
        await call.answer("Bajarilmoqda…")
        await asyncio.sleep(2)
        try:
            view = await _detail_view(manager, tg_id)
            if view and isinstance(call.message, Message):
                await _edit(call.message, *view)
        except Exception as exc:
            log.debug("Holatni yangilab bo'lmadi: %s", type(exc).__name__)

    @r.callback_query(F.data.regexp(r"^del:ask:\d+$"))
    async def on_delete_ask(call: CallbackQuery, manager: "BotManager"):
        tg_id = int(call.data.split(":")[2])
        info = await manager.get_info(tg_id, with_users=False)
        if info is None:
            await call.answer("Bot topilmadi.", show_alert=True)
            return
        await call.answer()
        if isinstance(call.message, Message):
            await _edit(call.message, t_confirm_delete(info), kb_confirm_delete(tg_id))

    @r.callback_query(F.data.regexp(r"^del:yes:\d+$"))
    async def on_delete_yes(call: CallbackQuery, manager: "BotManager"):
        tg_id = int(call.data.split(":")[2])
        manager.spawn(manager.delete_bot(tg_id), name=f"delete-{tg_id}")
        await call.answer("O'chirilmoqda…")
        await asyncio.sleep(2)
        try:
            text, markup = await _list_view(manager)
            if isinstance(call.message, Message):
                await _edit(call.message, text, markup)
        except Exception as exc:
            log.debug("Ro'yxatni yangilab bo'lmadi: %s", type(exc).__name__)

    # ---- kino boshqaruvi (admin)
    @r.message(Command("addmovie"))
    async def cmd_addmovie(message: Message, state: FSMContext):
        await state.set_state(AddMovie.waiting_video)
        await message.answer(T_ADDMOVIE_VIDEO)

    @r.message(Command("delmovie"))
    async def cmd_delmovie(message: Message, command: CommandObject, bot_ctx: BotContext):
        code = (command.args or "").strip().lower()
        if not MOVIE_CODE_RE.match(code):
            await message.answer("Foydalanish: <code>/delmovie 101</code>")
            return
        ok = await bot_ctx.bot_db.delete_movie(code)
        await message.answer("🗑 Kino o'chirildi." if ok else T_MOVIE_NOT_FOUND)

    @r.message(Command("movies"))
    async def cmd_movies(message: Message, bot_ctx: BotContext):
        total, items = await bot_ctx.bot_db.list_movies(40)
        if not total:
            await message.answer(T_NO_MOVIES)
            return
        lines = [f"🎬 <code>{html.escape(m['code'])}</code> — {html.escape(m['title'][:40])} (👁 {m['views']})"
                 for m in items]
        extra = f"\n… va yana {total - len(items)} ta" if total > len(items) else ""
        await message.answer(f"🎞 <b>Kinolar: {total} ta</b>\n\n" + "\n".join(lines) + extra)

    # ---- majburiy obuna kanallari (admin)
    @r.message(Command("addchannel"))
    async def cmd_addchannel(message: Message, command: CommandObject, bot: Bot, bot_ctx: BotContext):
        args = (command.args or "").split()
        if not args or not CHANNEL_REF_RE.match(args[0]):
            await message.answer(T_ADDCHANNEL_USAGE)
            return
        if len(await bot_ctx.bot_db.list_channels()) >= MAX_CHANNELS:
            await message.answer(T_CHANNEL_LIMIT)
            return
        try:
            chat = await bot.get_chat(args[0])
        except TelegramAPIError:
            await message.answer(T_CHANNEL_NOT_FOUND)
            return
        if getattr(chat.type, "value", chat.type) not in ("channel", "supergroup"):
            await message.answer(T_CHANNEL_BAD_TYPE)
            return
        try:
            me = await bot.get_chat_member(chat.id, bot.id)
        except TelegramAPIError:
            me = None
        if me is None or getattr(me.status, "value", me.status) not in ("administrator", "creator"):
            await message.answer(T_BOT_NOT_ADMIN)
            return
        link = args[1] if len(args) > 1 else (f"https://t.me/{chat.username}" if chat.username else None)
        if not link or not link.startswith(("https://t.me/", "http://t.me/")):
            await message.answer(T_NEED_LINK)
            return
        title = chat.title or args[0]
        await bot_ctx.bot_db.add_channel(chat.id, title, link)
        await message.answer(f"✅ Majburiy obunaga qo'shildi: <b>{html.escape(title)}</b>")

    @r.message(Command("delchannel"))
    async def cmd_delchannel(message: Message, command: CommandObject, bot: Bot, bot_ctx: BotContext):
        arg = (command.args or "").strip()
        if not CHANNEL_REF_RE.match(arg):
            await message.answer(T_DELCHANNEL_USAGE)
            return
        chat_id: int | None
        if arg.startswith("-100"):
            chat_id = int(arg)
        else:
            try:
                chat_id = (await bot.get_chat(arg)).id
            except TelegramAPIError:
                chat_id = None
        ok = chat_id is not None and await bot_ctx.bot_db.delete_channel(chat_id)
        await message.answer("🗑 Kanal o'chirildi." if ok else T_CHANNEL_NOT_FOUND)

    @r.message(Command("channels"))
    async def cmd_channels(message: Message, bot_ctx: BotContext):
        channels = await bot_ctx.bot_db.list_channels()
        if not channels:
            await message.answer(T_NO_CHANNELS)
            return
        lines = [f"📢 <b>{html.escape(c['title'])}</b> — <code>{c['chat_id']}</code>" for c in channels]
        await message.answer(f"🔔 <b>Majburiy obuna kanallari: {len(channels)} ta</b>\n\n" + "\n".join(lines))

    @r.message(AddMovie.waiting_video, F.video | F.document)
    async def got_movie_file(message: Message, state: FSMContext):
        if message.video:
            file_id, ftype = message.video.file_id, "video"
        else:
            file_id, ftype = message.document.file_id, "document"
        await state.update_data(file_id=file_id, file_type=ftype)
        await state.set_state(AddMovie.waiting_info)
        await message.answer(T_ADDMOVIE_INFO)

    @r.message(AddMovie.waiting_video)
    async def movie_need_file(message: Message):
        await message.answer(T_ADDMOVIE_NEED_FILE)

    @r.message(AddMovie.waiting_info, F.text)
    async def got_movie_info(message: Message, state: FSMContext, bot_ctx: BotContext):
        parts = message.text.strip().split(maxsplit=1)
        code = parts[0].lower()
        if not MOVIE_CODE_RE.match(code):
            await message.answer(T_BAD_CODE)
            return
        title = parts[1].strip()[:200] if len(parts) > 1 else code
        data = await state.get_data()
        if not await bot_ctx.bot_db.add_movie(code, data["file_id"], data["file_type"], title):
            await message.answer(T_CODE_TAKEN)
            return
        await state.clear()
        await message.answer(
            f"✅ <b>Kino qo'shildi!</b>\n\n🔑 Kod: <code>{html.escape(code)}</code>\n"
            f"🎬 Nomi: {html.escape(title)}\n\nFoydalanuvchi shu kodni botga yuborsa, kino keladi."
        )

    @r.message(AddMovie.waiting_info)
    async def movie_need_info(message: Message):
        await message.answer(T_ADDMOVIE_NEED_INFO)

    return r


def create_common_router(admin_ids: frozenset[int]) -> Router:
    """Hamma uchun umumiy handlerlar: /start /help /setwelcome."""
    r = Router(name="common")

    def is_admin(message: Message) -> bool:
        return bool(message.from_user and message.from_user.id in admin_ids)

    @r.message(CommandStart())
    async def cmd_start(message: Message, state: FSMContext, manager: "BotManager",
                        bot_ctx: BotContext, settings: Settings):
        await state.clear()
        welcome = await manager.fdb.get_setting(bot_ctx.key, "welcome") or settings.default_welcome
        await message.answer(welcome, parse_mode=None)
        if is_admin(message):
            await message.answer(T_PANEL, reply_markup=kb_main())

    @r.message(Command("help"))
    async def cmd_help(message: Message):
        await message.answer(T_HELP_ADMIN if is_admin(message) else T_HELP_USER)

    @r.message(Command("setwelcome"))
    async def cmd_setwelcome(message: Message, command: CommandObject, manager: "BotManager",
                             bot_ctx: BotContext):
        uid = message.from_user.id if message.from_user else None
        if uid is None or not (uid in admin_ids or uid == bot_ctx.owner_id):
            await message.answer(T_ADMIN_ONLY)
            return
        text = (command.args or "").strip()
        if not text or len(text) > 1000:
            await message.answer(T_SETWELCOME_USAGE)
            return
        await manager.fdb.set_setting(bot_ctx.key, "welcome", text)
        await message.answer(T_SETWELCOME_OK)

    @r.message(Command("newbot", "mybots", "deletebot", "stats", "cancel", "addmovie", "delmovie", "movies", "addchannel", "delchannel", "channels"))
    async def cmd_admin_only(message: Message):  # admin bo'lmaganlar uchun
        await message.answer(T_ADMIN_ONLY)

    @r.callback_query(F.data.startswith("sub:check:"))
    async def on_sub_check(call: CallbackQuery, bot: Bot, bot_ctx: BotContext):
        code = call.data.split(":", 2)[2]
        user_id = call.from_user.id
        if user_id not in admin_ids:
            channels = await bot_ctx.bot_db.list_channels()
            if channels and await missing_channels(bot, user_id, channels):
                await call.answer(T_SUBSCRIBE_FAIL, show_alert=True)
                return
        await call.answer()
        try:
            if isinstance(call.message, Message):
                await call.message.delete()
        except TelegramAPIError:
            pass
        movie = await bot_ctx.bot_db.get_movie(code) if MOVIE_CODE_RE.match(code) else None
        if movie is None:
            await bot.send_message(user_id, T_MOVIE_NOT_FOUND)
        elif not await deliver_movie(bot, user_id, movie, bot_ctx.bot_db):
            await bot.send_message(user_id, T_MOVIE_SEND_FAIL)

    @r.callback_query()
    async def cb_fallback(call: CallbackQuery):
        await call.answer(T_STALE, show_alert=True)

    @r.message(F.chat.type == "private", F.text)
    async def on_code(message: Message, bot: Bot, bot_ctx: BotContext):
        """Kod -> (majburiy obuna tekshiruvi) -> shu koddagi kino."""
        code = message.text.strip().lower()
        movie = await bot_ctx.bot_db.get_movie(code) if MOVIE_CODE_RE.match(code) else None
        if movie is None:
            await message.answer(T_MOVIE_NOT_FOUND)
            return
        user_id = message.from_user.id
        if user_id not in admin_ids:  # adminlar tekshiruvdan o'tmaydi
            channels = await bot_ctx.bot_db.list_channels()
            missing = await missing_channels(bot, user_id, channels) if channels else []
            if missing:
                await message.answer(T_SUBSCRIBE, reply_markup=kb_subscribe(missing, code))
                return
        if not await deliver_movie(bot, message.chat.id, movie, bot_ctx.bot_db):
            await message.answer(T_MOVIE_SEND_FAIL)

    @r.message(F.chat.type == "private")
    async def fallback(message: Message):
        await message.answer(T_FALLBACK)

    return r


def build_dispatcher(*, settings: Settings, manager: "BotManager", bot_ctx: BotContext) -> Dispatcher:
    """Har bir bot uchun BIR XIL dastur nusxasi."""
    dp = Dispatcher(storage=MemoryStorage(), settings=settings, manager=manager, bot_ctx=bot_ctx)
    dp.update.outer_middleware(UserTrackingMiddleware(bot_ctx.bot_db))
    dp.include_router(create_factory_router(settings.admin_ids))
    dp.include_router(create_common_router(settings.admin_ids))
    dp.errors.register(on_error)
    return dp


# =============================================================================
# 9. BOT MANAGER
# =============================================================================
USER_COMMANDS = [BotCommand(command="start", description="Bosh menyu"),
                 BotCommand(command="help", description="Yordam")]
ADMIN_COMMANDS = [
    BotCommand(command="start", description="Bosh menyu"),
    BotCommand(command="newbot", description="Yangi bot yaratish"),
    BotCommand(command="mybots", description="Botlar ro'yxati"),
    BotCommand(command="deletebot", description="Botni o'chirish"),
    BotCommand(command="addmovie", description="Kino qo'shish"),
    BotCommand(command="delmovie", description="Kinoni o'chirish"),
    BotCommand(command="movies", description="Kinolar ro'yxati"),
    BotCommand(command="addchannel", description="Majburiy obuna kanali"),
    BotCommand(command="delchannel", description="Kanalni o'chirish"),
    BotCommand(command="channels", description="Kanallar ro'yxati"),
    BotCommand(command="stats", description="Statistika"),
    BotCommand(command="help", description="Yordam"),
]


@dataclass
class _Runtime:
    ctx: BotContext
    state: BotState = BotState.STOPPED
    task: asyncio.Task | None = None
    last_error: str | None = None
    restarts: int = 0


class BotManager:
    """Har bir bot — alohida asyncio Task (supervisor). Bittasining xatosi boshqalarga ta'sir qilmaydi."""

    def __init__(self, settings: Settings, fdb: FactoryDB, cipher: TokenCipher) -> None:
        self.settings = settings
        self.fdb = fdb
        self.cipher = cipher
        self._runtimes: dict[int, _Runtime] = {}
        self._lock = asyncio.Lock()
        self._bg: set[asyncio.Task] = set()
        self._main_id: int | None = None

    # ---- yordamchilar
    def _db_path(self, key: int) -> Path:
        return self.settings.data_dir / "bots" / ("main" if key == MAIN_KEY else str(key)) / "bot.db"

    def bot_db_for(self, key: int) -> BotDB:
        return BotDB(self._db_path(key))

    def spawn(self, coro, *, name: str = "bg") -> None:
        task = asyncio.create_task(coro, name=name)
        self._bg.add(task)
        task.add_done_callback(self._bg_done)

    def _bg_done(self, task: asyncio.Task) -> None:
        self._bg.discard(task)
        if not task.cancelled() and task.exception() is not None:
            log.error("Fon vazifasi xatosi: %s", redact(repr(task.exception())))

    @staticmethod
    async def _probe(token: str) -> User:
        bot = Bot(token=token)
        try:
            return await bot.get_me()
        finally:
            await bot.session.close()

    # ---- ishga tushirish / tiklash
    async def start_main(self) -> None:
        me = await self._probe(self.settings.main_token)
        self._main_id = me.id
        ctx = BotContext(MAIN_KEY, me.username or "", None, self.bot_db_for(MAIN_KEY))
        await ctx.bot_db.init()
        async with self._lock:
            self._launch(ctx, self.settings.main_token)
        log.info("Asosiy bot ishga tushirildi: @%s", me.username)

    async def restore_bots(self) -> None:
        records = await self.fdb.list_bots()
        restored = 0
        for rec in records:
            if rec.desired_state != "running":
                continue
            try:
                await self.start_bot(rec.tg_id)
                restored += 1
            except Exception:
                log.exception("Botni tiklab bo'lmadi: @%s", rec.username)
        log.info("Tiklangan botlar: %d / %d", restored, len(records))

    def _launch(self, ctx: BotContext, token: str) -> _Runtime:
        rt = _Runtime(ctx=ctx, state=BotState.STARTING)
        self._runtimes[ctx.key] = rt
        rt.task = asyncio.create_task(self._supervise(rt, token), name=f"bot-{ctx.key}")
        return rt

    async def start_bot(self, tg_id: int) -> None:
        async with self._lock:
            rec = await self.fdb.get_bot(tg_id)
            if rec is None:
                raise BotNotFoundError(str(tg_id))
            await self.fdb.set_desired_state(tg_id, "running")
            rt = self._runtimes.get(tg_id)
            if rt and rt.task and not rt.task.done():
                return
            token = self.cipher.decrypt(rec.token_enc)
            ctx = BotContext(tg_id, rec.username, rec.owner_id, self.bot_db_for(tg_id))
            await ctx.bot_db.init()
            self._launch(ctx, token)

    @staticmethod
    async def _cancel(rt: _Runtime) -> None:
        if rt.task and not rt.task.done():
            rt.task.cancel()
            await asyncio.wait({rt.task}, timeout=STOP_TIMEOUT)

    async def stop_bot(self, tg_id: int, *, persist: bool = True) -> None:
        async with self._lock:
            if await self.fdb.get_bot(tg_id) is None:
                raise BotNotFoundError(str(tg_id))
            rt = self._runtimes.get(tg_id)
            if rt:
                await self._cancel(rt)
            if persist:
                await self.fdb.set_desired_state(tg_id, "stopped")

    async def restart_bot(self, tg_id: int) -> None:
        await self.stop_bot(tg_id, persist=False)
        await self.start_bot(tg_id)

    async def delete_bot(self, tg_id: int) -> None:
        async with self._lock:
            if await self.fdb.get_bot(tg_id) is None:
                raise BotNotFoundError(str(tg_id))
            rt = self._runtimes.pop(tg_id, None)
            if rt:
                await self._cancel(rt)
            await self.fdb.delete_bot(tg_id)
            await asyncio.to_thread(shutil.rmtree, self._db_path(tg_id).parent, True)
        log.info("Bot tizimdan o'chirildi: id=%s", tg_id)

    async def shutdown(self) -> None:
        log.info("Tizim to'xtatilmoqda...")
        async with self._lock:
            tasks = []
            for rt in self._runtimes.values():
                if rt.task and not rt.task.done():
                    rt.task.cancel()
                    tasks.append(rt.task)
            if tasks:
                await asyncio.wait(tasks, timeout=STOP_TIMEOUT)
        for t in list(self._bg):
            t.cancel()

    # ---- yangi bot qo'shish
    async def add_bot(self, token: str, owner_id: int) -> BotRecord:
        token = token.strip()
        if not is_valid_token_format(token):
            raise BotAddError("Token formati noto'g'ri. Namuna: 123456789:AAH... (@BotFather bergan token).")
        if token == self.settings.main_token:
            raise BotAddError("Bu asosiy botning tokeni.")
        try:
            me = await self._probe(token)
        except TokenValidationError as exc:
            raise BotAddError("Token formati noto'g'ri.") from exc
        except TelegramUnauthorizedError as exc:
            raise BotAddError("Token yaroqsiz yoki @BotFather orqali bekor qilingan.") from exc
        except TelegramNetworkError as exc:
            raise BotAddError("Telegram bilan bog'lanib bo'lmadi. Birozdan keyin urinib ko'ring.") from exc
        except TelegramAPIError as exc:
            raise BotAddError("Telegram tokenni qabul qilmadi.") from exc

        if me.id == self._main_id:
            raise BotAddError("Bu asosiy botning o'zi.")
        existing = await self.fdb.get_bot(me.id)
        if existing:
            raise BotAddError(f"Bu bot allaqachon qo'shilgan: @{existing.username}")
        try:
            rec = await self.fdb.add_bot(tg_id=me.id, username=me.username or str(me.id), name=me.full_name,
                                         token_enc=self.cipher.encrypt(token), owner_id=owner_id)
        except DuplicateBotError as exc:
            raise BotAddError("Bu bot allaqachon qo'shilgan.") from exc
        await self.start_bot(rec.tg_id)
        log.info("Yangi bot qo'shildi: @%s (id=%s)", rec.username, rec.tg_id)
        return rec

    # ---- holat / statistika
    async def _info(self, rec: BotRecord, with_users: bool) -> BotInfo:
        rt = self._runtimes.get(rec.tg_id)
        users = await self.bot_db_for(rec.tg_id).count_users() if with_users else None
        return BotInfo(rec, rt.state if rt else BotState.STOPPED, rt.last_error if rt else None,
                       rt.restarts if rt else 0, users)

    async def snapshot(self, with_users: bool = False) -> list[BotInfo]:
        return [await self._info(rec, with_users) for rec in await self.fdb.list_bots()]

    async def get_info(self, tg_id: int, with_users: bool = True) -> BotInfo | None:
        rec = await self.fdb.get_bot(tg_id)
        return await self._info(rec, with_users) if rec else None

    async def stats(self) -> FactoryStats:
        infos = await self.snapshot(with_users=True)
        running, stopped, crashed = _counts(infos)
        main_users = await self.bot_db_for(MAIN_KEY).count_users()
        return FactoryStats(len(infos), running, stopped, crashed,
                            main_users + sum(i.users or 0 for i in infos))

    # ---- supervisor
    async def _set_commands(self, bot: Bot) -> None:
        try:
            await bot.set_my_commands(USER_COMMANDS, scope=BotCommandScopeDefault())
            for admin_id in self.settings.admin_ids:
                try:
                    await bot.set_my_commands(ADMIN_COMMANDS, scope=BotCommandScopeChat(chat_id=admin_id))
                except TelegramAPIError:
                    pass  # admin bu botga hali /start bosmagan bo'lishi mumkin
        except TelegramAPIError as exc:
            log.warning("Buyruqlar menyusini o'rnatib bo'lmadi: %s", redact(str(exc)))

    async def _run_polling(self, rt: _Runtime, bot: Bot) -> None:
        dp = build_dispatcher(settings=self.settings, manager=self, bot_ctx=rt.ctx)
        me = await bot.get_me()  # bekor qilingan token -> TelegramUnauthorizedError
        if me.username and me.username != rt.ctx.username:
            rt.ctx.username = me.username
            if rt.ctx.key != MAIN_KEY:
                await self.fdb.update_username(rt.ctx.key, me.username)
        await self._set_commands(bot)
        rt.state = BotState.RUNNING
        rt.last_error = None
        log.info("Bot polling boshladi: @%s", rt.ctx.username)

        poll = asyncio.create_task(dp.start_polling(
            bot, handle_signals=False, close_bot_session=False,
            allowed_updates=dp.resolve_used_update_types()))
        try:
            while True:
                done, _ = await asyncio.wait({poll}, timeout=HEALTH_INTERVAL)
                if done:
                    break
                try:  # aiogram bekor qilingan tokenda o'zi cheksiz qayta urinadi — shuning uchun tekshiramiz
                    await bot.get_me()
                except TelegramUnauthorizedError:
                    raise
                except Exception as exc:
                    log.warning("Health-check xatosi @%s: %s", rt.ctx.username, redact(str(exc)))
            await poll
        finally:
            if not poll.done():
                poll.cancel()
                await asyncio.wait({poll}, timeout=STOP_TIMEOUT)

    async def _supervise(self, rt: _Runtime, token: str) -> None:
        key = rt.ctx.key
        bot = Bot(token=token, default=DefaultBotProperties(parse_mode=ParseMode.HTML))
        backoff = 2
        try:
            while True:
                started = time.monotonic()
                rt.state = BotState.STARTING
                try:
                    await self._run_polling(rt, bot)
                    return
                except asyncio.CancelledError:
                    raise
                except TelegramUnauthorizedError:
                    rt.state = BotState.INVALID_TOKEN
                    rt.last_error = "Token yaroqsiz (bekor qilingan)"
                    log.error("Token yaroqsiz bo'lib qoldi: @%s", rt.ctx.username)
                    if key != MAIN_KEY:
                        await self.fdb.set_desired_state(key, "stopped")
                    return
                except Exception as exc:
                    rt.state = BotState.CRASHED
                    rt.last_error = f"{type(exc).__name__}: {redact(str(exc))[:150]}"
                    log.exception("Bot xatolik bilan to'xtadi: @%s", rt.ctx.username)
                if time.monotonic() - started > 60:
                    backoff = 2
                rt.restarts += 1
                log.info("@%s %d soniyadan keyin qayta uriniladi", rt.ctx.username, backoff)
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2, 120)
        finally:
            if rt.state is not BotState.INVALID_TOKEN:
                rt.state = BotState.STOPPED
            await bot.session.close()


# =============================================================================
# 10. KIRISH NUQTASI
# =============================================================================
async def _health(request: web.Request) -> web.Response:
    return web.Response(text="OK")


async def start_web_server() -> web.AppRunner:
    """Render/UptimeRobot uchun kichik health-server. PORT muhit o'zgaruvchisi bo'lsagina yoqiladi."""
    app = web.Application()
    app.router.add_get("/", _health)
    app.router.add_get("/health", _health)
    runner = web.AppRunner(app)
    await runner.setup()
    port = int(os.environ.get("PORT", "10000"))
    await web.TCPSite(runner, "0.0.0.0", port).start()
    log.info("Health-server ishga tushdi: port %s", port)
    return runner


async def main() -> None:
    try:
        settings = Settings.load()
        cipher = TokenCipher(settings.fernet_key)
    except (ConfigError, ValueError) as exc:
        print(f"Konfiguratsiya xatosi: {exc}", file=sys.stderr)
        raise SystemExit(2)

    setup_logging(settings.log_level, settings.log_dir)
    fdb = FactoryDB(settings.data_dir / "factory.db")
    await fdb.init()
    manager = BotManager(settings, fdb, cipher)

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except (NotImplementedError, RuntimeError):
            pass  # Windows: Ctrl+C -> KeyboardInterrupt

    web_runner: web.AppRunner | None = None
    try:
        if os.getenv("PORT"):  # Render PORT ni o'zi beradi; kompyuteringizda lokal ishlaganda yoqilmaydi
            web_runner = await start_web_server()
        await manager.start_main()
        await manager.restore_bots()
        log.info("Bot Factory ishga tushdi. To'xtatish: Ctrl+C")
        await stop.wait()
    except Exception as exc:
        log.critical("Ishga tushirishda xatolik: %s", redact(f"{type(exc).__name__}: {exc}"))
        raise SystemExit(1)
    finally:
        await manager.shutdown()
        if web_runner is not None:
            await web_runner.cleanup()


if __name__ == "__main__":
    if "--genkey" in sys.argv:
        print(Fernet.generate_key().decode())
        raise SystemExit(0)
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
