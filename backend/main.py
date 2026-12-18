import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from fastapi import Depends, FastAPI, File, Header, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from sqlalchemy import create_engine, text

APP_DIR = Path(__file__).resolve().parent
DEFAULT_SQLITE = f"sqlite:///{APP_DIR / 'jamhub.db'}"
DATABASE_URL = os.getenv("DATABASE_URL", DEFAULT_SQLITE)
IS_SQLITE = DATABASE_URL.startswith("sqlite")

UPLOAD_DIR = Path(os.getenv("UPLOAD_DIR", str(APP_DIR / "uploads")))
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
JWT_SECRET = os.getenv("JWT_SECRET", "jamhub_dev_secret_key_2026")

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False} if IS_SQLITE else {},
    pool_pre_ping=True,
)

app = FastAPI(
    title="JamHub API",
    description="REST API социальной сети для музыкантов, меломанов и организаторов событий JamHub",
    version="2.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.mount("/uploads", StaticFiles(directory=str(UPLOAD_DIR)), name="uploads")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def is_recently_online(last_seen: str) -> bool:
    if not last_seen:
        return False
    try:
        dt = datetime.fromisoformat(str(last_seen).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - dt).total_seconds() <= 180
    except Exception:
        return False


def format_last_seen(last_seen: str, online_flag: bool = False) -> str:
    if online_flag:
        return "Онлайн"
    if not last_seen:
        return "Был(а) недавно"
    try:
        dt = datetime.fromisoformat(str(last_seen).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        mins = int((datetime.now(timezone.utc) - dt).total_seconds() // 60)
        if mins < 1:
            return "Онлайн"
        if mins < 60:
            return f"Был(а) {mins} мин назад"
        hours = mins // 60
        if hours < 24:
            return f"Был(а) {hours} ч назад"
        return f"Был(а) {dt.strftime('%d.%m в %H:%M')}"
    except Exception:
        return "Был(а) недавно"


def touch_user_online(conn, user_id: int) -> None:
    now_str = utc_now_iso()
    conn.execute(
        text("UPDATE users SET is_online = 1, last_seen = :ls WHERE id = :id"),
        {"ls": now_str, "id": user_id},
    )


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100_000)
    return f"{salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt, hex_hash = stored_hash.split("$", 1)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100_000)
        return hmac.compare_digest(dk.hex(), hex_hash)
    except ValueError:
        return False


def create_token(user_id: int, role: str) -> str:
    header = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).decode().rstrip("=")
    payload = base64.urlsafe_b64encode(
        json.dumps({"sub": user_id, "role": role, "exp": int(time.time()) + 86400 * 14}).encode()
    ).decode().rstrip("=")
    sig = hmac.new(JWT_SECRET.encode(), f"{header}.{payload}".encode(), hashlib.sha256).digest()
    sig_b64 = base64.urlsafe_b64encode(sig).decode().rstrip("=")
    return f"{header}.{payload}.{sig_b64}"


def decode_token(token: str) -> dict:
    try:
        parts = token.split(".")
        if len(parts) != 3:
            raise ValueError("Invalid token")
        header_b64, payload_b64, sig_b64 = parts
        expected_sig = hmac.new(JWT_SECRET.encode(), f"{header_b64}.{payload_b64}".encode(), hashlib.sha256).digest()
        expected_b64 = base64.urlsafe_b64encode(expected_sig).decode().rstrip("=")
        if not hmac.compare_digest(sig_b64, expected_b64):
            raise ValueError("Invalid signature")
        padded = payload_b64 + "=" * (-len(payload_b64) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded))
        if data.get("exp", 0) < time.time():
            raise ValueError("Token expired")
        return data
    except Exception as exc:
        raise HTTPException(status_code=401, detail="Недействительный или просроченный токен") from exc


def get_current_user_id(authorization: Optional[str] = Header(default=None)) -> int:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Требуется авторизация")
    payload = decode_token(authorization.split(" ", 1)[1])
    uid = int(payload["sub"])
    with engine.begin() as conn:
        touch_user_online(conn, uid)
    return uid


def get_optional_user_id(authorization: Optional[str] = Header(default=None)) -> Optional[int]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    try:
        uid = int(decode_token(authorization.split(" ", 1)[1])["sub"])
        with engine.begin() as conn:
            touch_user_online(conn, uid)
        return uid
    except HTTPException:
        return None


def safe_add_column(conn, table: str, column: str, definition: str) -> None:
    try:
        conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {column} {definition}"))
    except Exception:
        pass


def init_db() -> None:
    pk_col = "INTEGER PRIMARY KEY AUTOINCREMENT" if IS_SQLITE else "SERIAL PRIMARY KEY"
    with engine.begin() as conn:
        conn.execute(text(f"""
            CREATE TABLE IF NOT EXISTS users (
                id {pk_col},
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                name TEXT NOT NULL,
                age INTEGER DEFAULT 20,
                city TEXT NOT NULL DEFAULT 'Москва',
                role TEXT NOT NULL DEFAULT 'Музыкант',
                instrument TEXT DEFAULT '',
                skill_level TEXT DEFAULT 'Любитель',
                genres TEXT DEFAULT 'Рок, Инди',
                bio TEXT DEFAULT '',
                avatar_url TEXT DEFAULT '',
                playlist_url TEXT DEFAULT '',
                last_seen TEXT DEFAULT '',
                looking_for_company INTEGER DEFAULT 0,
                is_online INTEGER DEFAULT 1,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """))
        conn.execute(text(f"""
            CREATE TABLE IF NOT EXISTS messages (
                id {pk_col},
                sender_id INTEGER NOT NULL REFERENCES users(id),
                receiver_id INTEGER NOT NULL REFERENCES users(id),
                text TEXT NOT NULL,
                is_read INTEGER DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """))
        conn.execute(text(f"""
            CREATE TABLE IF NOT EXISTS events (
                id {pk_col},
                organizer_id INTEGER NOT NULL REFERENCES users(id),
                title TEXT NOT NULL,
                event_date TEXT NOT NULL,
                event_time TEXT NOT NULL,
                city TEXT NOT NULL,
                address TEXT NOT NULL,
                genre TEXT DEFAULT 'Джем / Рок',
                description TEXT NOT NULL,
                poster_url TEXT DEFAULT '',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """))
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS event_favorites (
                user_id INTEGER NOT NULL REFERENCES users(id),
                event_id INTEGER NOT NULL REFERENCES events(id),
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (user_id, event_id)
            )
        """))
        conn.execute(text(f"""
            CREATE TABLE IF NOT EXISTS communities (
                id {pk_col},
                name TEXT NOT NULL,
                city TEXT NOT NULL,
                genre TEXT NOT NULL,
                description TEXT NOT NULL,
                members_count INTEGER DEFAULT 1
            )
        """))
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS community_members (
                community_id INTEGER NOT NULL REFERENCES communities(id),
                user_id INTEGER NOT NULL REFERENCES users(id),
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (community_id, user_id)
            )
        """))
        conn.execute(text(f"""
            CREATE TABLE IF NOT EXISTS community_posts (
                id {pk_col},
                community_id INTEGER NOT NULL REFERENCES communities(id),
                author_id INTEGER NOT NULL REFERENCES users(id),
                text TEXT NOT NULL,
                image_url TEXT DEFAULT '',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """))

        safe_add_column(conn, "users", "playlist_url", "TEXT DEFAULT ''")
        safe_add_column(conn, "users", "last_seen", "TEXT DEFAULT ''")
        safe_add_column(conn, "messages", "is_read", "INTEGER DEFAULT 0")
        safe_add_column(conn, "community_posts", "image_url", "TEXT DEFAULT ''")

        now_str = utc_now_iso()
        cnt = conn.execute(text("SELECT COUNT(*) FROM users")).scalar_one()
        if cnt == 0:
            demo_pw = hash_password("jamhub123")
            users_seed = [
                {"email": "dmitry@jamhub.ru", "pw": demo_pw, "name": "Dmitry Levitan", "age": 20, "city": "Москва", "role": "Музыкант", "inst": "Вокал", "lvl": "Продвинутый", "genres": "Рок, Альтернатива, Поп-рок", "bio": "Пою больше 5 лет, ищу гитариста и ударника для авторского проекта.", "av": "", "pl": "https://music.yandex.ru/", "ls": now_str, "comp": 1, "on": 1},
                {"email": "ivan@jamhub.ru", "pw": demo_pw, "name": "Иванов Иван", "age": 23, "city": "Москва", "role": "Музыкант", "inst": "Гитара", "lvl": "Продвинутый", "genres": "Рок, Блюз, Инди", "bio": "Играю на электрогитаре 7 лет, есть свой педальборд и опыт выступлений на локальных джемах.", "av": "", "pl": "https://open.spotify.com/", "ls": now_str, "comp": 0, "on": 1},
                {"email": "anna@jamhub.ru", "pw": demo_pw, "name": "Соколова Анна", "age": 24, "city": "Москва", "role": "Музыкант", "inst": "Бас", "lvl": "Средний", "genres": "Инди, Фанк, Рок", "bio": "Ищу группу для регулярных репетиций 2 раза в неделю в центре Москвы.", "av": "", "pl": "https://music.yandex.ru/", "ls": now_str, "comp": 1, "on": 1},
                {"email": "alex@jamhub.ru", "pw": demo_pw, "name": "Петров Алексей", "age": 26, "city": "Санкт-Петербург", "role": "Музыкант", "inst": "Ударные", "lvl": "Профи", "genres": "Метал, Рок, Панк", "bio": "Сессионный барабанщик, открыт к новым коллективам и совместным записям.", "av": "", "pl": "", "ls": "2026-12-17T18:30:00Z", "comp": 0, "on": 0},
                {"email": "alina@jamhub.ru", "pw": demo_pw, "name": "Морозова Алина", "age": 25, "city": "Москва", "role": "Меломан", "inst": "", "lvl": "Слушатель", "genres": "Инди, Электроника, Джаз", "bio": "Обожаю живые концерты, ищу компанию на фестивали и камерные джемы.", "av": "", "pl": "https://music.yandex.ru/", "ls": now_str, "comp": 1, "on": 1},
                {"email": "maxim@jamhub.ru", "pw": demo_pw, "name": "Волков Максим", "age": 31, "city": "Москва", "role": "Организатор", "inst": "", "lvl": "Организатор", "genres": "Джаз, Рок, Инди", "bio": "Организую еженедельные открытые джем-сейшны и локальные шоукейсы в Москве.", "av": "", "pl": "", "ls": now_str, "comp": 0, "on": 1},
            ]
            for u in users_seed:
                conn.execute(
                    text("""INSERT INTO users (email, password_hash, name, age, city, role, instrument, skill_level, genres, bio, avatar_url, playlist_url, last_seen, looking_for_company, is_online)
                            VALUES (:email, :pw, :name, :age, :city, :role, :inst, :lvl, :genres, :bio, :av, :pl, :ls, :comp, :on)"""),
                    u,
                )

            for s, r, t, rd in [
                (2, 1, "Привет! Видел твой профиль, круто что поёшь 5 лет. Поиграем на выходных?", 1),
                (1, 2, "Привет! Да, с радостью! Какой формат репетиции рассматриваешь?", 1),
                (2, 1, "Есть точка на Курской в субботу в 18:00, можем устроить джем.", 0),
            ]:
                conn.execute(
                    text("INSERT INTO messages (sender_id, receiver_id, text, is_read) VALUES (:s, :r, :t, :rd)"),
                    {"s": s, "r": r, "t": t, "rd": rd},
                )

            for org, title, dt, tm, city, addr, genre, desc in [
                (6, "Открытый Инди-Джем на Курской", "2026-12-20", "19:00", "Москва", "ул. Нижняя Сыромятническая, 10", "Инди / Рок", "Еженедельная встреча музыкантов и слушателей. На сцене базовый бэклайн: ударная установка, два гитарных стека и вокальная линия."),
                (6, "Зимний Акустический Вечер", "2026-12-24", "20:00", "Москва", "Покровский бульвар, 14", "Акустика / Фолк", "Тёплый камерный вечер с авторскими песнями, знакомствами и свободным микрофоном для участников JamHub."),
                (4, "Петербургский Блюз-Сейшн", "2026-12-26", "19:30", "Санкт-Петербург", "Лиговский проспект, 74", "Блюз / Джаз", "Собираемся поиграть классический блюз и фанк, приглашаем басистов, клавишников и вокалистов."),
            ]:
                conn.execute(
                    text("""INSERT INTO events (organizer_id, title, event_date, event_time, city, address, genre, description)
                            VALUES (:org, :title, :dt, :tm, :city, :addr, :genre, :desc)"""),
                    {"org": org, "title": title, "dt": dt, "tm": tm, "city": city, "addr": addr, "genre": genre, "desc": desc},
                )

            for name, city, genre, desc, mcnt in [
                ("Московский Рок и Инди Джем", "Москва", "Рок, Инди", "Сообщество для поиска участников в группы и совместных репетиций в Москве.", 4),
                ("Продюсеры и Битмейкеры", "Москва", "Электроника, Хип-хоп", "Обмен сэмплами, фидбек на демки и поиск вокалистов.", 2),
                ("Пойдём на концерт!", "Санкт-Петербург", "Все жанры", "Поиск компании на концерты, фестивали и локальные гиги.", 3),
            ]:
                conn.execute(
                    text("INSERT INTO communities (name, city, genre, description, members_count) VALUES (:n, :c, :g, :d, :m)"),
                    {"n": name, "c": city, "g": genre, "d": desc, "m": mcnt},
                )

        cm_cnt = conn.execute(text("SELECT COUNT(*) FROM community_members")).scalar_one()
        if cm_cnt == 0:
            pairs = [
                (1, 1), (1, 2), (1, 3), (1, 6),
                (2, 1), (2, 5),
                (3, 3), (3, 4), (3, 5),
            ]
            for cid, uid in pairs:
                try:
                    conn.execute(
                        text("INSERT INTO community_members (community_id, user_id) VALUES (:c, :u)"),
                        {"c": cid, "u": uid},
                    )
                except Exception:
                    pass

        cp_cnt = conn.execute(text("SELECT COUNT(*) FROM community_posts")).scalar_one()
        if cp_cnt == 0:
            posts = [
                (1, 2, "Всем привет! В субботу собираемся на джем на Курской в 18:00, кто с нами? Нужны бас и вокал."),
                (1, 3, "Я могу подойти с басом к 18:30, скиньте ориентировочный сет-лист!"),
                (2, 5, "Поделитесь ссылками на ваши свежие инди/электроника плейлисты в профилях — послушаем вместе."),
                (3, 4, "Кто идёт на зимний блюз-сейшн на Лиговском 26 декабря? Можно встретиться у входа."),
            ]
            for cid, aid, txt in posts:
                conn.execute(
                    text("INSERT INTO community_posts (community_id, author_id, text) VALUES (:c, :a, :t)"),
                    {"c": cid, "a": aid, "t": txt},
                )


init_db()


class RegisterRequest(BaseModel):
    email: str
    password: str
    name: str
    age: int = 20
    city: str = "Москва"
    role: str = "Музыкант"
    instrument: str = ""
    skill_level: str = "Любитель"
    genres: str = "Рок, Инди"
    bio: str = ""
    avatar_url: str = ""
    playlist_url: str = ""
    looking_for_company: bool = False


class LoginRequest(BaseModel):
    email: str
    password: str


class ProfileUpdateRequest(BaseModel):
    name: Optional[str] = None
    age: Optional[int] = None
    city: Optional[str] = None
    instrument: Optional[str] = None
    skill_level: Optional[str] = None
    genres: Optional[str] = None
    bio: Optional[str] = None
    avatar_url: Optional[str] = None
    playlist_url: Optional[str] = None
    looking_for_company: Optional[bool] = None


class MessageCreateRequest(BaseModel):
    text: str


class EventCreateRequest(BaseModel):
    title: str
    event_date: str
    event_time: str
    city: str
    address: str
    genre: str = "Джем / Рок"
    description: str


class CommunityCreateRequest(BaseModel):
    name: str
    city: str = "Москва"
    genre: str = "Рок"
    description: str = ""


class CommunityPostRequest(BaseModel):
    text: str = ""
    image_url: str = ""


STOP_WORDS = {
    "ищу", "для", "или", "как", "что", "это", "все", "есть", "лет", "при",
    "про", "под", "над", "без", "уже", "очень", "могу", "быть", "свой", "свою",
}


def extract_keywords(text_val: str) -> set:
    words = re.findall(r"[a-zA-Zа-яА-ЯёЁ0-9]{3,}", (text_val or "").lower())
    return {w for w in words if w not in STOP_WORDS}


def detect_platform(url: str) -> str:
    low = (url or "").lower()
    if "yandex" in low:
        return "Яндекс Музыка"
    if "spotify" in low:
        return "Spotify"
    if "apple" in low:
        return "Apple Music"
    if "vk.com" in low or "vk.ru" in low:
        return "VK Музыка"
    if "youtube" in low or "youtu.be" in low:
        return "YouTube Music"
    return "Плейлист" if low.startswith("http") else ""


def compute_smart_match(me: dict, other: dict) -> tuple[int, str]:
    reasons = []
    genres_a = {g.strip().lower() for g in (me.get("genres") or "").split(",") if g.strip()}
    genres_b = {g.strip().lower() for g in (other.get("genres") or "").split(",") if g.strip()}
    genre_overlap = genres_a & genres_b
    genre_union = genres_a | genres_b
    genre_score = (len(genre_overlap) / len(genre_union)) if genre_union else 0.3
    if genre_overlap:
        reasons.append("жанры: " + ", ".join(sorted(g.capitalize() for g in list(genre_overlap)[:2])))

    bio_a = extract_keywords(me.get("bio", ""))
    bio_b = extract_keywords(other.get("bio", ""))
    bio_overlap = bio_a & bio_b
    bio_score = min(1.0, len(bio_overlap) / 3.0) if bio_overlap else 0.0
    if bio_overlap:
        reasons.append("интересы в описании")

    pl_a = detect_platform(me.get("playlist_url", ""))
    pl_b = detect_platform(other.get("playlist_url", ""))
    pl_score = 0.0
    if pl_a and pl_b:
        pl_score = 1.0 if pl_a == pl_b else 0.6
        reasons.append(f"плейлист ({pl_b})")
    elif pl_b:
        pl_score = 0.35

    city_a = (me.get("city") or "").strip().lower()
    city_b = (other.get("city") or "").strip().lower()
    city_score = 1.0 if city_a and city_a == city_b else 0.0
    if city_score > 0:
        reasons.append("один город")

    total = 40 + (genre_score * 35) + (bio_score * 10) + (pl_score * 8) + (city_score * 7)
    score = min(99, max(45, int(round(total))))
    reason_text = " • ".join(reasons) if reasons else "Рекомендуемый профиль"
    return score, reason_text


def serialize_user(row_map: dict, me: Optional[dict] = None) -> dict:
    d = dict(row_map)
    d.pop("password_hash", None)
    d["looking_for_company"] = bool(d.get("looking_for_company"))
    last_seen = str(d.get("last_seen") or "")
    online_now = is_recently_online(last_seen)
    d["is_online"] = online_now
    d["last_seen"] = last_seen
    d["status_text"] = format_last_seen(last_seen, online_now)
    d["playlist_url"] = d.get("playlist_url") or ""
    d["playlist_platform"] = detect_platform(d["playlist_url"])
    if me:
        score, reason = compute_smart_match(me, d)
        d["match_score"] = score
        d["match_reason"] = reason
    else:
        d["match_score"] = 85
        d["match_reason"] = "Подбор по жанрам и городу"
    return d


@app.get("/api/health")
def health():
    return {"status": "ok", "service": "JamHub API", "version": "2.0.0", "db": "sqlite" if IS_SQLITE else "postgresql"}


@app.post("/api/upload/photo")
async def upload_photo(file: UploadFile = File(...)):
    ext = Path(file.filename or "photo.png").suffix.lower() or ".png"
    if ext not in {".png", ".jpg", ".jpeg", ".webp", ".gif"}:
        raise HTTPException(status_code=400, detail="Поддерживаются только изображения (PNG, JPG, WEBP)")
    filename = f"{secrets.token_hex(12)}{ext}"
    dest = UPLOAD_DIR / filename
    content = await file.read()
    if len(content) > 5 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="Размер фото не должен превышать 5 МБ")
    dest.write_bytes(content)
    return {"url": f"/uploads/{filename}"}


@app.post("/api/auth/register")
def register(req: RegisterRequest):
    if req.role == "Музыкант" and not req.instrument.strip():
        raise HTTPException(status_code=400, detail="Для роли «Музыкант» необходимо указать музыкальный инструмент")
    email_clean = req.email.strip().lower()
    now_str = utc_now_iso()
    with engine.begin() as conn:
        exists = conn.execute(text("SELECT id FROM users WHERE email = :e"), {"e": email_clean}).fetchone()
        if exists:
            raise HTTPException(status_code=400, detail="Пользователь с таким email уже существует")
        pw_hash = hash_password(req.password)
        conn.execute(
            text("""INSERT INTO users
                    (email, password_hash, name, age, city, role, instrument, skill_level, genres, bio, avatar_url, playlist_url, last_seen, looking_for_company, is_online)
                    VALUES (:email, :pw, :name, :age, :city, :role, :inst, :lvl, :genres, :bio, :av, :pl, :ls, :comp, 1)"""),
            {
                "email": email_clean, "pw": pw_hash, "name": req.name.strip(), "age": req.age,
                "city": req.city.strip(), "role": req.role, "inst": req.instrument.strip(),
                "lvl": req.skill_level, "genres": req.genres.strip(), "bio": req.bio.strip(),
                "av": req.avatar_url.strip(), "pl": req.playlist_url.strip(), "ls": now_str,
                "comp": 1 if req.looking_for_company else 0,
            },
        )
        row = conn.execute(text("SELECT * FROM users WHERE email = :e"), {"e": email_clean}).mappings().first()
    user = serialize_user(dict(row))
    return {"token": create_token(user["id"], req.role), "user": user}


@app.post("/api/auth/login")
def login(req: LoginRequest):
    with engine.begin() as conn:
        row = conn.execute(
            text("SELECT * FROM users WHERE email = :e"),
            {"e": req.email.strip().lower()},
        ).mappings().first()
        if not row or not verify_password(req.password, row["password_hash"]):
            raise HTTPException(status_code=401, detail="Неверный email или пароль")
        touch_user_online(conn, row["id"])
        row = conn.execute(text("SELECT * FROM users WHERE id = :id"), {"id": row["id"]}).mappings().first()
    user = serialize_user(dict(row))
    return {"token": create_token(user["id"], user["role"]), "user": user}


@app.get("/api/users/me")
def get_me(user_id: int = Depends(get_current_user_id)):
    with engine.connect() as conn:
        row = conn.execute(text("SELECT * FROM users WHERE id = :id"), {"id": user_id}).mappings().first()
    if not row:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    return serialize_user(dict(row))


@app.put("/api/users/me")
def update_me(req: ProfileUpdateRequest, user_id: int = Depends(get_current_user_id)):
    with engine.begin() as conn:
        row = conn.execute(text("SELECT * FROM users WHERE id = :id"), {"id": user_id}).mappings().first()
        if not row:
            raise HTTPException(status_code=404, detail="Пользователь не найден")
        conn.execute(
            text("""UPDATE users SET name=:name, age=:age, city=:city, instrument=:inst,
                    skill_level=:lvl, genres=:genres, bio=:bio, avatar_url=:av, playlist_url=:pl,
                    looking_for_company=:comp
                    WHERE id=:id"""),
            {
                "name": req.name if req.name is not None else row["name"],
                "age": req.age if req.age is not None else row["age"],
                "city": req.city if req.city is not None else row["city"],
                "inst": req.instrument if req.instrument is not None else row["instrument"],
                "lvl": req.skill_level if req.skill_level is not None else row["skill_level"],
                "genres": req.genres if req.genres is not None else row["genres"],
                "bio": req.bio if req.bio is not None else row["bio"],
                "av": req.avatar_url if req.avatar_url is not None else row["avatar_url"],
                "pl": req.playlist_url if req.playlist_url is not None else (row["playlist_url"] or ""),
                "comp": (1 if req.looking_for_company else 0) if req.looking_for_company is not None else row["looking_for_company"],
                "id": user_id,
            },
        )
        updated = conn.execute(text("SELECT * FROM users WHERE id = :id"), {"id": user_id}).mappings().first()
    return serialize_user(dict(updated))


@app.get("/api/users")
def list_users(
    q: str = Query(default=""),
    instrument: str = Query(default=""),
    city: str = Query(default=""),
    role: str = Query(default=""),
    company_only: bool = Query(default=False),
    current_user_id: Optional[int] = Depends(get_optional_user_id),
):
    with engine.connect() as conn:
        me = None
        if current_user_id:
            r = conn.execute(text("SELECT * FROM users WHERE id = :id"), {"id": current_user_id}).mappings().first()
            if r:
                me = dict(r)
        rows = conn.execute(text("SELECT * FROM users")).mappings().all()

    users = []
    q_low = q.strip().lower()
    inst_low = instrument.strip().lower()
    city_low = city.strip().lower()

    for r in rows:
        if current_user_id and r["id"] == current_user_id:
            continue
        if inst_low and inst_low not in (r["instrument"] or "").lower():
            continue
        if city_low and city_low not in (r["city"] or "").lower():
            continue
        if role and r["role"] != role:
            continue
        if company_only and not r["looking_for_company"]:
            continue
        if q_low:
            haystack = " ".join([r["name"] or "", r["genres"] or "", r["instrument"] or "", r["bio"] or "", r["role"] or ""]).lower()
            if q_low not in haystack:
                continue
        users.append(serialize_user(dict(r), me))

    users.sort(key=lambda u: u["match_score"], reverse=True)
    return users


@app.get("/api/chats")
def list_chats(user_id: int = Depends(get_current_user_id)):
    with engine.connect() as conn:
        rows = conn.execute(
            text("""
                SELECT u.id, u.name, u.avatar_url, u.role, u.instrument, u.is_online, u.last_seen,
                       m.text AS last_message, m.created_at AS last_time,
                       (SELECT COUNT(*) FROM messages mu
                        WHERE mu.sender_id = u.id AND mu.receiver_id = :uid AND (mu.is_read = 0 OR mu.is_read IS NULL)) AS unread_count
                FROM users u
                JOIN messages m ON m.id = (
                    SELECT m2.id FROM messages m2
                    WHERE (m2.sender_id = :uid AND m2.receiver_id = u.id)
                       OR (m2.sender_id = u.id AND m2.receiver_id = :uid)
                    ORDER BY m2.id DESC LIMIT 1
                )
                WHERE u.id != :uid
                ORDER BY m.id DESC
            """),
            {"uid": user_id},
        ).mappings().all()
    res = []
    for r in rows:
        d = dict(r)
        last_seen = str(d.get("last_seen") or "")
        online_now = is_recently_online(last_seen)
        d["is_online"] = online_now
        d["last_seen"] = last_seen
        d["status_text"] = format_last_seen(last_seen, online_now)
        d["unread_count"] = int(d.get("unread_count") or 0)
        d["last_time"] = str(d.get("last_time") or "")
        res.append(d)
    return res


@app.get("/api/chats/{peer_id}")
def get_chat_messages(peer_id: int, user_id: int = Depends(get_current_user_id)):
    with engine.begin() as conn:
        peer = conn.execute(
            text("SELECT id, name, avatar_url, role, instrument, is_online, last_seen FROM users WHERE id = :pid"),
            {"pid": peer_id},
        ).mappings().first()
        if not peer:
            raise HTTPException(status_code=404, detail="Собеседник не найден")
        conn.execute(
            text("UPDATE messages SET is_read = 1 WHERE sender_id = :pid AND receiver_id = :uid AND (is_read = 0 OR is_read IS NULL)"),
            {"pid": peer_id, "uid": user_id},
        )
        msgs = conn.execute(
            text("""SELECT * FROM messages
                    WHERE (sender_id = :uid AND receiver_id = :pid) OR (sender_id = :pid AND receiver_id = :uid)
                    ORDER BY id ASC"""),
            {"uid": user_id, "pid": peer_id},
        ).mappings().all()
    peer_d = dict(peer)
    last_seen = str(peer_d.get("last_seen") or "")
    online_now = is_recently_online(last_seen)
    peer_d["is_online"] = online_now
    peer_d["last_seen"] = last_seen
    peer_d["status_text"] = format_last_seen(last_seen, online_now)
    msg_list = []
    for m in msgs:
        md = dict(m)
        md["created_at"] = str(md.get("created_at") or "")
        md["is_read"] = bool(md.get("is_read"))
        msg_list.append(md)
    return {"peer": peer_d, "messages": msg_list}


@app.post("/api/chats/{peer_id}")
def send_chat_message(peer_id: int, req: MessageCreateRequest, user_id: int = Depends(get_current_user_id)):
    if not req.text.strip():
        raise HTTPException(status_code=400, detail="Сообщение не может быть пустым")
    with engine.begin() as conn:
        peer = conn.execute(text("SELECT id FROM users WHERE id = :pid"), {"pid": peer_id}).fetchone()
        if not peer:
            raise HTTPException(status_code=404, detail="Получатель не найден")
        conn.execute(
            text("INSERT INTO messages (sender_id, receiver_id, text, is_read) VALUES (:s, :r, :t, 0)"),
            {"s": user_id, "r": peer_id, "t": req.text.strip()},
        )
        msg = conn.execute(
            text("SELECT * FROM messages WHERE sender_id = :s AND receiver_id = :r ORDER BY id DESC LIMIT 1"),
            {"s": user_id, "r": peer_id},
        ).mappings().first()
    res = dict(msg)
    res["created_at"] = str(res.get("created_at") or "")
    res["is_read"] = bool(res.get("is_read"))
    return res


@app.get("/api/events")
def list_events(city: str = Query(default=""), current_user_id: Optional[int] = Depends(get_optional_user_id)):
    with engine.connect() as conn:
        rows = conn.execute(
            text("""
                SELECT e.*, u.name AS organizer_name,
                       (SELECT COUNT(*) FROM event_favorites ef WHERE ef.event_id = e.id) AS favorites_count
                FROM events e
                JOIN users u ON u.id = e.organizer_id
                ORDER BY e.event_date ASC, e.id DESC
            """)
        ).mappings().all()
        fav_ids = set()
        if current_user_id:
            fav_rows = conn.execute(
                text("SELECT event_id FROM event_favorites WHERE user_id = :uid"),
                {"uid": current_user_id},
            ).fetchall()
            fav_ids = {r[0] for r in fav_rows}

    city_low = city.strip().lower()
    events = []
    for r in rows:
        if city_low and city_low not in (r["city"] or "").lower():
            continue
        ev = dict(r)
        ev["is_favorite"] = ev["id"] in fav_ids
        ev["created_at"] = str(ev.get("created_at") or "")
        events.append(ev)
    return events


@app.post("/api/events")
def create_event(req: EventCreateRequest, user_id: int = Depends(get_current_user_id)):
    with engine.begin() as conn:
        conn.execute(
            text("""INSERT INTO events (organizer_id, title, event_date, event_time, city, address, genre, description)
                    VALUES (:org, :title, :dt, :tm, :city, :addr, :genre, :desc)"""),
            {"org": user_id, "title": req.title.strip(), "dt": req.event_date, "tm": req.event_time,
             "city": req.city.strip(), "addr": req.address.strip(), "genre": req.genre.strip(), "desc": req.description.strip()},
        )
        ev = conn.execute(
            text("""SELECT e.*, u.name AS organizer_name, 0 AS favorites_count
                    FROM events e JOIN users u ON u.id = e.organizer_id
                    WHERE e.organizer_id = :org ORDER BY e.id DESC LIMIT 1"""),
            {"org": user_id},
        ).mappings().first()
    res = dict(ev)
    res["is_favorite"] = False
    res["created_at"] = str(res.get("created_at") or "")
    return res


@app.post("/api/events/{event_id}/favorite")
def toggle_event_favorite(event_id: int, user_id: int = Depends(get_current_user_id)):
    with engine.begin() as conn:
        exists = conn.execute(
            text("SELECT 1 FROM event_favorites WHERE user_id = :uid AND event_id = :eid"),
            {"uid": user_id, "eid": event_id},
        ).fetchone()
        if exists:
            conn.execute(
                text("DELETE FROM event_favorites WHERE user_id = :uid AND event_id = :eid"),
                {"uid": user_id, "eid": event_id},
            )
            is_fav = False
        else:
            conn.execute(
                text("INSERT INTO event_favorites (user_id, event_id) VALUES (:uid, :eid)"),
                {"uid": user_id, "eid": event_id},
            )
            is_fav = True
        cnt = conn.execute(
            text("SELECT COUNT(*) FROM event_favorites WHERE event_id = :eid"),
            {"eid": event_id},
        ).scalar_one()
    return {"event_id": event_id, "is_favorite": is_fav, "favorites_count": cnt}


@app.get("/api/communities")
def list_communities(current_user_id: Optional[int] = Depends(get_optional_user_id)):
    with engine.connect() as conn:
        rows = conn.execute(
            text("""
                SELECT c.id, c.name, c.city, c.genre, c.description,
                       (SELECT COUNT(*) FROM community_members cm WHERE cm.community_id = c.id) AS members_count,
                       (SELECT COUNT(*) FROM community_posts cp WHERE cp.community_id = c.id) AS posts_count
                FROM communities c
                ORDER BY members_count DESC, c.id ASC
            """)
        ).mappings().all()
        joined_ids = set()
        if current_user_id:
            jr = conn.execute(
                text("SELECT community_id FROM community_members WHERE user_id = :uid"),
                {"uid": current_user_id},
            ).fetchall()
            joined_ids = {r[0] for r in jr}
    res = []
    for r in rows:
        d = dict(r)
        d["is_member"] = d["id"] in joined_ids
        d["members_count"] = int(d.get("members_count") or 0)
        d["posts_count"] = int(d.get("posts_count") or 0)
        res.append(d)
    return res


@app.post("/api/communities")
def create_community(req: CommunityCreateRequest, user_id: int = Depends(get_current_user_id)):
    name = req.name.strip()
    if len(name) < 2:
        raise HTTPException(status_code=400, detail="Введите название сообщества")
    city = req.city.strip() or "Москва"
    genre = req.genre.strip() or "Рок"
    description = req.description.strip()
    with engine.begin() as conn:
        conn.execute(
            text("""INSERT INTO communities (name, city, genre, description, members_count)
                    VALUES (:name, :city, :genre, :desc, 1)"""),
            {"name": name, "city": city, "genre": genre, "desc": description},
        )
        row = conn.execute(
            text("SELECT id, name, city, genre, description, members_count FROM communities WHERE name = :name ORDER BY id DESC LIMIT 1"),
            {"name": name},
        ).mappings().first()
        cid = row["id"]
        conn.execute(
            text("INSERT INTO community_members (community_id, user_id) VALUES (:cid, :uid)"),
            {"cid": cid, "uid": user_id},
        )
    return {
        "id": cid,
        "name": row["name"],
        "city": row["city"],
        "genre": row["genre"],
        "description": row["description"],
        "members_count": 1,
        "posts_count": 0,
        "is_member": True,
    }


@app.get("/api/communities/{community_id}")
def get_community_detail(community_id: int, current_user_id: Optional[int] = Depends(get_optional_user_id)):
    with engine.connect() as conn:
        c = conn.execute(
            text("SELECT id, name, city, genre, description FROM communities WHERE id = :cid"),
            {"cid": community_id},
        ).mappings().first()
        if not c:
            raise HTTPException(status_code=404, detail="Сообщество не найдено")
        members_rows = conn.execute(
            text("""
                SELECT u.* FROM users u
                JOIN community_members cm ON cm.user_id = u.id
                WHERE cm.community_id = :cid
                ORDER BY u.name ASC
            """),
            {"cid": community_id},
        ).mappings().all()
        posts_rows = conn.execute(
            text("""
                SELECT cp.id, cp.community_id, cp.author_id, cp.text, COALESCE(cp.image_url, '') AS image_url, cp.created_at,
                       u.name AS author_name, u.avatar_url AS author_avatar_url, u.role AS author_role
                FROM community_posts cp
                JOIN users u ON u.id = cp.author_id
                WHERE cp.community_id = :cid
                ORDER BY cp.id DESC
            """),
            {"cid": community_id},
        ).mappings().all()
        is_member = False
        if current_user_id:
            jm = conn.execute(
                text("SELECT 1 FROM community_members WHERE community_id = :cid AND user_id = :uid"),
                {"cid": community_id, "uid": current_user_id},
            ).fetchone()
            is_member = jm is not None

    members = [serialize_user(dict(r)) for r in members_rows]
    posts = []
    for p in posts_rows:
        pd = dict(p)
        pd["created_at"] = str(pd.get("created_at") or "")
        posts.append(pd)

    return {
        "id": c["id"],
        "name": c["name"],
        "city": c["city"],
        "genre": c["genre"],
        "description": c["description"],
        "is_member": is_member,
        "members_count": len(members),
        "posts_count": len(posts),
        "members": members,
        "posts": posts,
    }


@app.post("/api/communities/{community_id}/toggle")
def toggle_community_membership(community_id: int, user_id: int = Depends(get_current_user_id)):
    with engine.begin() as conn:
        c = conn.execute(text("SELECT id FROM communities WHERE id = :cid"), {"cid": community_id}).fetchone()
        if not c:
            raise HTTPException(status_code=404, detail="Сообщество не найдено")
        exists = conn.execute(
            text("SELECT 1 FROM community_members WHERE community_id = :cid AND user_id = :uid"),
            {"cid": community_id, "uid": user_id},
        ).fetchone()
        if exists:
            conn.execute(
                text("DELETE FROM community_members WHERE community_id = :cid AND user_id = :uid"),
                {"cid": community_id, "uid": user_id},
            )
            is_member = False
        else:
            conn.execute(
                text("INSERT INTO community_members (community_id, user_id) VALUES (:cid, :uid)"),
                {"cid": community_id, "uid": user_id},
            )
            is_member = True
        cnt = conn.execute(
            text("SELECT COUNT(*) FROM community_members WHERE community_id = :cid"),
            {"cid": community_id},
        ).scalar_one()
        conn.execute(
            text("UPDATE communities SET members_count = :cnt WHERE id = :cid"),
            {"cnt": cnt, "cid": community_id},
        )
    return {"community_id": community_id, "is_member": is_member, "members_count": int(cnt)}


@app.post("/api/communities/{community_id}/posts")
def create_community_post(community_id: int, req: CommunityPostRequest, user_id: int = Depends(get_current_user_id)):
    post_text = req.text.strip()
    post_image = req.image_url.strip()
    if not post_text and not post_image:
        raise HTTPException(status_code=400, detail="Добавьте текст или фото для поста")
    with engine.begin() as conn:
        c = conn.execute(text("SELECT id FROM communities WHERE id = :cid"), {"cid": community_id}).fetchone()
        if not c:
            raise HTTPException(status_code=404, detail="Сообщество не найдено")
        exists = conn.execute(
            text("SELECT 1 FROM community_members WHERE community_id = :cid AND user_id = :uid"),
            {"cid": community_id, "uid": user_id},
        ).fetchone()
        if not exists:
            conn.execute(
                text("INSERT INTO community_members (community_id, user_id) VALUES (:cid, :uid)"),
                {"cid": community_id, "uid": user_id},
            )
        conn.execute(
            text("INSERT INTO community_posts (community_id, author_id, text, image_url) VALUES (:cid, :aid, :t, :img)"),
            {"cid": community_id, "aid": user_id, "t": post_text, "img": post_image},
        )
        post = conn.execute(
            text("""
                SELECT cp.id, cp.community_id, cp.author_id, cp.text, COALESCE(cp.image_url, '') AS image_url, cp.created_at,
                       u.name AS author_name, u.avatar_url AS author_avatar_url, u.role AS author_role
                FROM community_posts cp
                JOIN users u ON u.id = cp.author_id
                WHERE cp.community_id = :cid AND cp.author_id = :aid
                ORDER BY cp.id DESC LIMIT 1
            """),
            {"cid": community_id, "aid": user_id},
        ).mappings().first()
    res = dict(post)
    res["created_at"] = str(res.get("created_at") or "")
    return res


@app.get("/api/notifications")
def get_notifications(user_id: int = Depends(get_current_user_id)):
    with engine.connect() as conn:
        unread_cnt = conn.execute(
            text("SELECT COUNT(*) FROM messages WHERE receiver_id = :uid AND (is_read = 0 OR is_read IS NULL)"),
            {"uid": user_id},
        ).scalar_one()
        unread_rows = conn.execute(
            text("""
                SELECT m.id, m.sender_id, m.text, m.created_at, u.name AS sender_name, u.avatar_url AS sender_avatar_url
                FROM messages m
                JOIN users u ON u.id = m.sender_id
                WHERE m.receiver_id = :uid AND (m.is_read = 0 OR m.is_read IS NULL)
                ORDER BY m.id DESC LIMIT 10
            """),
            {"uid": user_id},
        ).mappings().all()
        post_rows = conn.execute(
            text("""
                SELECT cp.id, cp.community_id, cp.text, cp.created_at, c.name AS community_name, u.name AS author_name
                FROM community_posts cp
                JOIN communities c ON c.id = cp.community_id
                JOIN users u ON u.id = cp.author_id
                ORDER BY cp.id DESC LIMIT 5
            """)
        ).mappings().all()

    items = []
    for r in unread_rows:
        items.append({
            "type": "message",
            "title": f"Новое сообщение от {r['sender_name']}",
            "body": r["text"],
            "peer_id": r["sender_id"],
            "peer_name": r["sender_name"],
            "peer_avatar_url": r["sender_avatar_url"] or "",
            "created_at": str(r["created_at"] or ""),
        })
    for p in post_rows:
        items.append({
            "type": "post",
            "title": f"Пост в «{p['community_name']}»",
            "body": f"{p['author_name']}: {p['text']}",
            "community_id": p["community_id"],
            "created_at": str(p["created_at"] or ""),
        })
    return {
        "unread_messages_count": int(unread_cnt or 0),
        "total_badge": int(unread_cnt or 0),
        "items": items,
    }


FRONTEND_INDEX = APP_DIR.parent / "frontend" / "index.html"
if FRONTEND_INDEX.exists():
    @app.get("/")
    def serve_frontend():
        return FileResponse(str(FRONTEND_INDEX))
