import base64
import hashlib
import hmac
import json
import os
import secrets
import time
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
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.mount("/uploads", StaticFiles(directory=str(UPLOAD_DIR)), name="uploads")


# --- Безопасность: хэширование паролей и JWT ---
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
        json.dumps({"sub": user_id, "role": role, "exp": int(time.time()) + 86400 * 7}).encode()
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
    return int(payload["sub"])


def get_optional_user_id(authorization: Optional[str] = Header(default=None)) -> Optional[int]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    try:
        return int(decode_token(authorization.split(" ", 1)[1])["sub"])
    except HTTPException:
        return None


# --- Инициализация схемы БД (PostgreSQL и SQLite) ---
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

        cnt = conn.execute(text("SELECT COUNT(*) FROM users")).scalar_one()
        if cnt == 0:
            demo_pw = hash_password("jamhub123")
            users_seed = [
                {"email": "dmitry@jamhub.ru", "pw": demo_pw, "name": "Dmitry Levitan", "age": 20, "city": "Москва", "role": "Музыкант", "inst": "Вокал", "lvl": "Продвинутый", "genres": "Рок, Альтернатива, Поп-рок", "bio": "Пою больше 5 лет, ищу гитариста и ударника для авторского проекта.", "av": "", "comp": 1, "on": 1},
                {"email": "ivan@jamhub.ru", "pw": demo_pw, "name": "Иванов Иван", "age": 23, "city": "Москва", "role": "Музыкант", "inst": "Гитара", "lvl": "Продвинутый", "genres": "Рок, Блюз, Инди", "bio": "Играю на электрогитаре 7 лет, есть своя педальборд-сборка и опыт выступлений.", "av": "", "comp": 0, "on": 1},
                {"email": "anna@jamhub.ru", "pw": demo_pw, "name": "Соколова Анна", "age": 24, "city": "Москва", "role": "Музыкант", "inst": "Бас", "lvl": "Средний", "genres": "Инди, Фанк, Рок", "bio": "Ищу группу для регулярных репетиций 2 раза в неделю в центре.", "av": "", "comp": 1, "on": 1},
                {"email": "alex@jamhub.ru", "pw": demo_pw, "name": "Петров Алексей", "age": 26, "city": "Санкт-Петербург", "role": "Музыкант", "inst": "Ударные", "lvl": "Профи", "genres": "Метал, Рок, Панк", "bio": "Сессионный барабанщик, открыт к новым коллективам и джемам.", "av": "", "comp": 0, "on": 0},
                {"email": "alina@jamhub.ru", "pw": demo_pw, "name": "Морозова Алина", "age": 25, "city": "Москва", "role": "Меломан", "inst": "", "lvl": "Слушатель", "genres": "Инди, Электроника, Джаз", "bio": "Обожаю живые концерты, ищу компанию на фестивали и камерные джемы.", "av": "", "comp": 1, "on": 1},
                {"email": "maxim@jamhub.ru", "pw": demo_pw, "name": "Волков Максим", "age": 31, "city": "Москва", "role": "Организатор", "inst": "", "lvl": "Организатор", "genres": "Джаз, Рок, Инди", "bio": "Организую еженедельные открытые джем-сейшны и локальные шоукейсы.", "av": "", "comp": 0, "on": 1},
            ]
            for u in users_seed:
                conn.execute(
                    text("""INSERT INTO users (email, password_hash, name, age, city, role, instrument, skill_level, genres, bio, avatar_url, looking_for_company, is_online)
                            VALUES (:email, :pw, :name, :age, :city, :role, :inst, :lvl, :genres, :bio, :av, :comp, :on)"""),
                    u,
                )

            for s, r, t in [
                (2, 1, "Привет! Видел твой профиль, круто что поёшь 5 лет. Поиграем на выходных?"),
                (1, 2, "Привет! Да, с радостью! Какой формат репетиции рассматриваешь?"),
                (2, 1, "Есть точка на Курской в субботу в 18:00, можем устроить джем."),
            ]:
                conn.execute(text("INSERT INTO messages (sender_id, receiver_id, text) VALUES (:s, :r, :t)"), {"s": s, "r": r, "t": t})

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
                ("Московский Рок и Инди Джем", "Москва", "Рок, Инди", "Сообщество для поиска участников в группы и совместных репетиций в Москве.", 42),
                ("Продюсеры и Битмейкеры", "Москва", "Электроника, Хип-хоп", "Обмен сэмплами, фидбек на демки и поиск вокалистов.", 28),
                ("Пойдём на концерт!", "Санкт-Петербург", "Все жанры", "Поиск компании на концерты, фестивали и локальные гиги.", 35),
            ]:
                conn.execute(
                    text("INSERT INTO communities (name, city, genre, description, members_count) VALUES (:n, :c, :g, :d, :m)"),
                    {"n": name, "c": city, "g": genre, "d": desc, "m": mcnt},
                )


init_db()


# --- Pydantic-схемы ---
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


def compute_taste_match(genres_a: str, genres_b: str) -> int:
    set_a = {g.strip().lower() for g in (genres_a or "").split(",") if g.strip()}
    set_b = {g.strip().lower() for g in (genres_b or "").split(",") if g.strip()}
    if not set_a or not set_b:
        return 65
    overlap = len(set_a & set_b)
    union = len(set_a | set_b)
    return min(99, max(50, int(55 + 44 * (overlap / union))))


def serialize_user(row_map: dict, current_genres: str = "") -> dict:
    d = dict(row_map)
    d.pop("password_hash", None)
    d["looking_for_company"] = bool(d.get("looking_for_company"))
    d["is_online"] = bool(d.get("is_online"))
    d["match_score"] = compute_taste_match(current_genres, d.get("genres", "")) if current_genres else 85
    return d


# --- Маршруты API ---
@app.get("/api/health")
def health():
    return {"status": "ok", "service": "JamHub API", "db": "sqlite" if IS_SQLITE else "postgresql"}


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
    with engine.begin() as conn:
        exists = conn.execute(text("SELECT id FROM users WHERE email = :e"), {"e": email_clean}).fetchone()
        if exists:
            raise HTTPException(status_code=400, detail="Пользователь с таким email уже существует")
        pw_hash = hash_password(req.password)
        conn.execute(
            text("""INSERT INTO users
                    (email, password_hash, name, age, city, role, instrument, skill_level, genres, bio, avatar_url, looking_for_company, is_online)
                    VALUES (:email, :pw, :name, :age, :city, :role, :inst, :lvl, :genres, :bio, :av, :comp, 1)"""),
            {
                "email": email_clean, "pw": pw_hash, "name": req.name.strip(), "age": req.age,
                "city": req.city.strip(), "role": req.role, "inst": req.instrument.strip(),
                "lvl": req.skill_level, "genres": req.genres.strip(), "bio": req.bio.strip(),
                "av": req.avatar_url.strip(), "comp": 1 if req.looking_for_company else 0,
            },
        )
        row = conn.execute(text("SELECT * FROM users WHERE email = :e"), {"e": email_clean}).mappings().first()
    user = serialize_user(dict(row))
    return {"token": create_token(user["id"], req.role), "user": user}


@app.post("/api/auth/login")
def login(req: LoginRequest):
    with engine.connect() as conn:
        row = conn.execute(
            text("SELECT * FROM users WHERE email = :e"),
            {"e": req.email.strip().lower()},
        ).mappings().first()
    if not row or not verify_password(req.password, row["password_hash"]):
        raise HTTPException(status_code=401, detail="Неверный email или пароль")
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
                    skill_level=:lvl, genres=:genres, bio=:bio, avatar_url=:av, looking_for_company=:comp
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
        current_genres = ""
        if current_user_id:
            r = conn.execute(text("SELECT genres FROM users WHERE id = :id"), {"id": current_user_id}).fetchone()
            if r:
                current_genres = r[0] or ""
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
            haystack = " ".join([r["name"] or "", r["genres"] or "", r["instrument"] or "", r["bio"] or ""]).lower()
            if q_low not in haystack:
                continue
        users.append(serialize_user(dict(r), current_genres))

    users.sort(key=lambda u: u["match_score"], reverse=True)
    return users


@app.get("/api/chats")
def list_chats(user_id: int = Depends(get_current_user_id)):
    with engine.connect() as conn:
        rows = conn.execute(
            text("""
                SELECT u.id, u.name, u.avatar_url, u.role, u.instrument, u.is_online,
                       m.text AS last_message, m.created_at AS last_time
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
        d["is_online"] = bool(d.get("is_online"))
        res.append(d)
    return res


@app.get("/api/chats/{peer_id}")
def get_chat_messages(peer_id: int, user_id: int = Depends(get_current_user_id)):
    with engine.connect() as conn:
        peer = conn.execute(
            text("SELECT id, name, avatar_url, role, instrument, is_online FROM users WHERE id = :pid"),
            {"pid": peer_id},
        ).mappings().first()
        if not peer:
            raise HTTPException(status_code=404, detail="Собеседник не найден")
        msgs = conn.execute(
            text("""SELECT * FROM messages
                    WHERE (sender_id = :uid AND receiver_id = :pid) OR (sender_id = :pid AND receiver_id = :uid)
                    ORDER BY id ASC"""),
            {"uid": user_id, "pid": peer_id},
        ).mappings().all()
    peer_d = dict(peer)
    peer_d["is_online"] = bool(peer_d.get("is_online"))
    return {"peer": peer_d, "messages": [dict(m) for m in msgs]}


@app.post("/api/chats/{peer_id}")
def send_chat_message(peer_id: int, req: MessageCreateRequest, user_id: int = Depends(get_current_user_id)):
    if not req.text.strip():
        raise HTTPException(status_code=400, detail="Сообщение не может быть пустым")
    with engine.begin() as conn:
        peer = conn.execute(text("SELECT id FROM users WHERE id = :pid"), {"pid": peer_id}).fetchone()
        if not peer:
            raise HTTPException(status_code=404, detail="Получатель не найден")
        conn.execute(
            text("INSERT INTO messages (sender_id, receiver_id, text) VALUES (:s, :r, :t)"),
            {"s": user_id, "r": peer_id, "t": req.text.strip()},
        )
        msg = conn.execute(
            text("SELECT * FROM messages WHERE sender_id = :s AND receiver_id = :r ORDER BY id DESC LIMIT 1"),
            {"s": user_id, "r": peer_id},
        ).mappings().first()
    return dict(msg)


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
def list_communities():
    with engine.connect() as conn:
        rows = conn.execute(text("SELECT * FROM communities ORDER BY members_count DESC")).mappings().all()
    return [dict(r) for r in rows]


FRONTEND_INDEX = APP_DIR.parent / "frontend" / "index.html"
if FRONTEND_INDEX.exists():
    @app.get("/")
    def serve_frontend():
        return FileResponse(str(FRONTEND_INDEX))
