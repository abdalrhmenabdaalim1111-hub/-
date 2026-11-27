from __future__ import annotations

import base64
import hmac
import os
import secrets
import sqlite3
import tempfile
import time
import uuid
import hashlib
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import httpx
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from dotenv import load_dotenv
from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel, Field

load_dotenv()
ROOT = Path(__file__).resolve().parent
DB_PATH = Path(os.getenv("DATABASE_PATH", str(ROOT / "data" / "wahaj.sqlite3")))
UPLOAD_DIR = Path(os.getenv("UPLOAD_DIR", str(ROOT / "uploads")))
MAX_UPLOAD = int(os.getenv("MAX_UPLOAD_MB", "1024")) * 1024 * 1024
SNAP_API = "https://businessapi.snapchat.com"
SNAP_TOKEN_URL = "https://accounts.snapchat.com/login/oauth2/access_token"
CHUNK_SIZE = 32 * 1024 * 1024
PRODUCTION = os.getenv("APP_ENV", "development").lower() == "production"


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime | None = None) -> str:
    return (dt or utcnow()).astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def connect_db() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(DB_PATH, timeout=30)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA foreign_keys=ON")
    return con


def init_db() -> None:
    with connect_db() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS posts (
          id TEXT PRIMARY KEY, title TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
          scheduled_at TEXT NOT NULL, video_path TEXT NOT NULL, video_name TEXT NOT NULL,
          video_size INTEGER NOT NULL, status TEXT NOT NULL, snap_id TEXT, last_error TEXT,
          created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS posts_schedule_status ON posts(status, scheduled_at);
        CREATE TABLE IF NOT EXISTS secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS oauth_states (state TEXT PRIMARY KEY, created_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS app_meta (name TEXT PRIMARY KEY, value TEXT NOT NULL);
        """)
        db.execute("UPDATE posts SET status='failed',last_error='توقف التطبيق أثناء الإرسال. تحقق من حساب سناب شات قبل إعادة المحاولة لتجنب تكرار المنشور.',updated_at=? WHERE status='processing'", (iso(),))


def encrypt_secret(value: str) -> str:
    key = os.getenv("SNAP_TOKEN_ENCRYPTION_KEY", "").strip()
    if not key:
        raise RuntimeError("SNAP_TOKEN_ENCRYPTION_KEY is not configured")
    return Fernet(key.encode()).encrypt(value.encode()).decode()


def decrypt_secret(value: str) -> str:
    key = os.getenv("SNAP_TOKEN_ENCRYPTION_KEY", "").strip()
    if not key:
        raise RuntimeError("SNAP_TOKEN_ENCRYPTION_KEY is not configured")
    try:
        return Fernet(key.encode()).decrypt(value.encode()).decode()
    except InvalidToken as exc:
        raise RuntimeError("Saved Snap credentials cannot be decrypted; check the encryption key") from exc


def save_secret(name: str, value: str) -> None:
    sealed = encrypt_secret(value)
    with connect_db() as db:
        db.execute("INSERT INTO secrets(name,value) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value", (name, sealed))


def read_secret(name: str) -> str | None:
    with connect_db() as db:
        row = db.execute("SELECT value FROM secrets WHERE name=?", (name,)).fetchone()
    return decrypt_secret(row["value"]) if row else None


def snap_configured() -> bool:
    return all(os.getenv(k, "").strip() for k in ("SNAP_CLIENT_ID", "SNAP_CLIENT_SECRET", "SNAP_REDIRECT_URI", "SNAP_TOKEN_ENCRYPTION_KEY"))


def public_status() -> dict[str, Any]:
    connected = False
    profile_id = get_meta("profile_id") or os.getenv("SNAP_PROFILE_ID", "").strip()
    try:
        connected = read_secret("refresh_token") is not None and bool(profile_id)
    except RuntimeError:
        connected = False
    return {
        "configured": snap_configured(), "connected": connected,
        "profile_id": profile_id if connected else None,
        "profile_name": get_meta("profile_name"),
        "api": "Public Profile API" if connected else None,
    }


def get_meta(key: str) -> str | None:
    with connect_db() as db:
        row = db.execute("SELECT value FROM app_meta WHERE name=?", (key,)).fetchone()
    return row["value"] if row else None


def set_meta(key: str, value: str) -> None:
    with connect_db() as db:
        db.execute("INSERT INTO app_meta(name,value) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value", (key, value))


async def refresh_access_token() -> str:
    access = read_secret("access_token")
    expiry = int(get_meta("token_expires_at") or "0")
    if access and expiry > int(time.time()) + 90:
        return access
    refresh = read_secret("refresh_token")
    client_id, client_secret = os.getenv("SNAP_CLIENT_ID", ""), os.getenv("SNAP_CLIENT_SECRET", "")
    if not refresh or not client_id or not client_secret:
        raise RuntimeError("Snap account is not connected")
    async with httpx.AsyncClient(timeout=35) as client:
        resp = await client.post(SNAP_TOKEN_URL, data={"grant_type": "refresh_token", "refresh_token": refresh, "client_id": client_id, "client_secret": client_secret})
    if resp.is_error:
        raise RuntimeError(f"Snap token refresh failed ({resp.status_code}): {resp.text[:500]}")
    data = resp.json()
    save_secret("access_token", data["access_token"])
    if data.get("refresh_token"):
        save_secret("refresh_token", data["refresh_token"])
    set_meta("token_expires_at", str(int(time.time()) + int(data.get("expires_in", 3600))))
    return data["access_token"]


async def snap_request(method: str, path: str, **kwargs: Any) -> httpx.Response:
    token = await refresh_access_token()
    headers = kwargs.pop("headers", {})
    headers["Authorization"] = f"Bearer {token}"
    async with httpx.AsyncClient(timeout=httpx.Timeout(300, connect=20)) as client:
        resp = await client.request(method, f"{SNAP_API}{path}", headers=headers, **kwargs)
    if resp.status_code == 401:
        # The token might have expired earlier than reported. Refresh once, then retry.
        with connect_db() as db:
            db.execute("UPDATE app_meta SET value='0' WHERE name='token_expires_at'")
        token = await refresh_access_token()
        headers["Authorization"] = f"Bearer {token}"
        async with httpx.AsyncClient(timeout=httpx.Timeout(300, connect=20)) as client:
            resp = await client.request(method, f"{SNAP_API}{path}", headers=headers, **kwargs)
    return resp


def check_snap_response(resp: httpx.Response) -> dict[str, Any]:
    try:
        data = resp.json()
    except ValueError:
        data = {"display_message": resp.text[:400]}
    if resp.is_error or data.get("request_status") == "ERROR":
        detail = data.get("display_message") or data.get("debug_message") or data.get("error_code") or f"Snap returned HTTP {resp.status_code}"
        raise RuntimeError(str(detail)[:600])
    return data


def encrypt_video(src: Path) -> tuple[Path, bytes, bytes]:
    key, iv = secrets.token_bytes(32), secrets.token_bytes(16)
    fd, name = tempfile.mkstemp(prefix="wahaj-", suffix=".enc")
    os.close(fd)
    dest = Path(name)
    padder = padding.PKCS7(algorithms.AES.block_size).padder()
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    try:
        with src.open("rb") as fin, dest.open("wb") as fout:
            while block := fin.read(1024 * 1024):
                padded = padder.update(block)
                if padded:
                    fout.write(encryptor.update(padded))
            fout.write(encryptor.update(padder.finalize()) + encryptor.finalize())
    except Exception:
        dest.unlink(missing_ok=True)
        raise
    return dest, key, iv


async def upload_to_snap(post: sqlite3.Row) -> str:
    profile = get_meta("profile_id") or os.getenv("SNAP_PROFILE_ID", "").strip()
    if not profile:
        raise RuntimeError("SNAP_PROFILE_ID is missing")
    encrypted, key, iv = encrypt_video(Path(post["video_path"]))
    try:
        create = await snap_request("POST", f"/v1/public_profiles/{profile}/media", json={
            "type": "VIDEO", "name": post["video_name"][:120],
            "key": base64.b64encode(key).decode(), "iv": base64.b64encode(iv).decode(),
        })
        media = check_snap_response(create)
        media_id, add_path, finalize_path = media.get("media_id"), media.get("add_path"), media.get("finalize_path")
        if not media_id or not add_path or not finalize_path:
            raise RuntimeError("Snap did not return media upload paths")
        part_no = 0
        with encrypted.open("rb") as src:
            while chunk := src.read(CHUNK_SIZE):
                part_no += 1
                if part_no > 35:
                    raise RuntimeError("Encrypted video exceeds Snap's multipart upload limit")
                resp = await snap_request("POST", add_path, data={"action": "ADD", "part_number": str(part_no)}, files={"file": (f"part-{part_no}.enc", chunk, "application/octet-stream")})
                check_snap_response(resp)
        final = await snap_request("POST", finalize_path, data={"action": "FINALIZE"})
        check_snap_response(final)
        payload: dict[str, Any] = {
            "media_id": media_id, "description": post["description"],
            "locale": os.getenv("SNAP_LOCALE", "ar_SA"),
        }
        scheduled = datetime.fromisoformat(post["scheduled_at"].replace("Z", "+00:00"))
        if scheduled > utcnow() + timedelta(seconds=45):
            payload["go_live_timestamp"] = post["scheduled_at"]
        posted = check_snap_response(await snap_request("POST", f"/v1/public_profiles/{profile}/spotlights", json=payload))
        snap_id = posted.get("spotlight_id")
        if not snap_id:
            raise RuntimeError("Snap accepted the request but did not return a Spotlight ID")
        return snap_id
    finally:
        encrypted.unlink(missing_ok=True)


def normalize_post(row: sqlite3.Row) -> dict[str, Any]:
    return {"id": row["id"], "title": row["title"], "description": row["description"], "scheduled_at": row["scheduled_at"],
            "video_name": row["video_name"], "video_size": row["video_size"], "status": row["status"],
            "snap_id": row["snap_id"], "last_error": row["last_error"], "created_at": row["created_at"], "updated_at": row["updated_at"]}


async def publish_ready_posts() -> None:
    now = utcnow()
    cutoff = iso(now + timedelta(days=29, hours=23))
    with connect_db() as db:
        rows = db.execute("SELECT * FROM posts WHERE status IN ('queued','retry') AND scheduled_at<=? ORDER BY scheduled_at LIMIT 3", (cutoff,)).fetchall()
    for post in rows:
        with connect_db() as db:
            changed = db.execute("UPDATE posts SET status='processing',updated_at=? WHERE id=? AND status IN ('queued','retry')", (iso(), post["id"])).rowcount
        if not changed:
            continue
        try:
            snap_id = await upload_to_snap(post)
            with connect_db() as db:
                db.execute("UPDATE posts SET status='scheduled',snap_id=?,last_error=NULL,updated_at=? WHERE id=?", (snap_id, iso(), post["id"]))
        except Exception as exc:
            with connect_db() as db:
                db.execute("UPDATE posts SET status='failed',last_error=?,updated_at=? WHERE id=?", (str(exc)[:600], iso(), post["id"]))


async def sync_live_posts() -> None:
    profile = get_meta("profile_id") or os.getenv("SNAP_PROFILE_ID", "").strip()
    if not profile:
        return
    with connect_db() as db:
        due = db.execute("SELECT id,snap_id FROM posts WHERE status='scheduled' AND scheduled_at<=? AND snap_id IS NOT NULL LIMIT 10", (iso(),)).fetchall()
    for post in due:
        try:
            response = check_snap_response(await snap_request("GET", f"/v1/public_profiles/{profile}/spotlights/{post['snap_id']}"))
            items = response.get("spotlights", [])
            spotlight = items[0].get("spotlight", {}) if items else {}
            if str(spotlight.get("status", "")).upper() == "LIVE":
                with connect_db() as db:
                    db.execute("UPDATE posts SET status='published',updated_at=? WHERE id=? AND status='scheduled'", (iso(), post["id"]))
        except Exception as exc:
            print(f"Spotlight status sync failed for {post['id']}: {exc}", flush=True)


async def scheduler_loop() -> None:
    while True:
        try:
            if public_status()["connected"]:
                await publish_ready_posts()
                await sync_live_posts()
        except Exception as exc:
            print(f"scheduler error: {exc}", flush=True)
        await __import__("asyncio").sleep(30)


@asynccontextmanager
async def lifespan(app: FastAPI):
    import asyncio
    if PRODUCTION and (len(os.getenv("APP_ADMIN_PASSWORD", "")) < 14 or len(os.getenv("APP_SESSION_SECRET", "")) < 32):
        raise RuntimeError("Production requires APP_ADMIN_PASSWORD (14+ characters) and APP_SESSION_SECRET (32+ characters)")
    init_db()
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    task = asyncio.create_task(scheduler_loop())
    yield
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass


app = FastAPI(title="وهج - جدولة Spotlight", version="1.0.0", lifespan=lifespan)


def valid_session(cookie: str | None) -> bool:
    secret = os.getenv("APP_SESSION_SECRET", "")
    if not cookie or len(secret) < 32 or "." not in cookie:
        return False
    payload, signature = cookie.rsplit(".", 1)
    expected = hmac.new(secret.encode(), payload.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature, expected):
        return False
    try:
        expiry = int(base64.urlsafe_b64decode(payload + "==").decode())
        return expiry > int(time.time())
    except (ValueError, UnicodeDecodeError):
        return False


@app.middleware("http")
async def require_admin_session(request: Request, call_next):
    if PRODUCTION and request.url.path.startswith("/api/") and request.url.path not in ("/api/health", "/api/auth/login", "/api/auth/logout", "/api/auth/callback"):
        if not valid_session(request.cookies.get("wahaj_session")):
            return JSONResponse({"detail": "سجل الدخول للمتابعة"}, status_code=401)
    return await call_next(request)


@app.post("/api/auth/login")
async def login(request: Request):
    if not PRODUCTION:
        return {"status": "development"}
    try:
        data = await request.json()
    except ValueError:
        raise HTTPException(400, "بيانات الدخول غير صالحة")
    password = str(data.get("password", ""))
    configured = os.getenv("APP_ADMIN_PASSWORD", "")
    if not hmac.compare_digest(password.encode(), configured.encode()):
        raise HTTPException(401, "كلمة المرور غير صحيحة")
    expires = int(time.time()) + 12 * 60 * 60
    payload = base64.urlsafe_b64encode(str(expires).encode()).decode().rstrip("=")
    signature = hmac.new(os.environ["APP_SESSION_SECRET"].encode(), payload.encode(), hashlib.sha256).hexdigest()
    response = JSONResponse({"status": "ok"})
    response.set_cookie("wahaj_session", f"{payload}.{signature}", max_age=12 * 60 * 60, httponly=True, secure=True, samesite="strict", path="/")
    return response


@app.post("/api/auth/logout")
def logout():
    response = JSONResponse({"status": "ok"})
    response.delete_cookie("wahaj_session", path="/", secure=PRODUCTION, httponly=True, samesite="strict")
    return response


class PostUpdate(BaseModel):
    title: str = Field(default="", max_length=70)
    description: str = Field(default="", max_length=160)
    scheduled_at: datetime


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok", "app": "wahaj"}


@app.get("/api/status")
def status() -> dict[str, Any]:
    snap = public_status()
    return {"snap": snap, "storage": "local", "scheduler": "active", "auth_required": PRODUCTION}


@app.get("/api/posts")
def list_posts() -> list[dict[str, Any]]:
    with connect_db() as db:
        rows = db.execute("SELECT * FROM posts ORDER BY scheduled_at ASC").fetchall()
    return [normalize_post(r) for r in rows]


@app.post("/api/posts", status_code=201)
async def create_post(title: str = Form(""), description: str = Form(""), scheduled_at: str = Form(...), video: UploadFile = File(...)) -> dict[str, Any]:
    title, description = title.strip(), description.strip()
    if len(title) > 70:
        raise HTTPException(400, "العنوان الداخلي يجب ألا يتجاوز ٧٠ حرفًا")
    if len(description) > 160:
        raise HTTPException(400, "الوصف يجب ألا يتجاوز ١٦٠ حرفًا")
    if Path(video.filename or "").suffix.lower() != ".mp4":
        raise HTTPException(400, "صيغة الفيديو المطلوبة هي MP4")
    try:
        moment = datetime.fromisoformat(scheduled_at.replace("Z", "+00:00"))
        if moment.tzinfo is None:
            moment = moment.astimezone()
        moment = moment.astimezone(timezone.utc)
    except ValueError as exc:
        raise HTTPException(400, "موعد النشر غير صالح") from exc
    if moment <= utcnow():
        raise HTTPException(400, "اختر موعدًا في المستقبل")
    post_id = str(uuid.uuid4())
    safe_name = Path(video.filename or "spotlight.mp4").name[:180]
    target = UPLOAD_DIR / f"{post_id}.mp4"
    size = 0
    try:
        with target.open("wb") as out:
            while data := await video.read(1024 * 1024):
                size += len(data)
                if size > MAX_UPLOAD:
                    raise HTTPException(413, f"الحد الأقصى لحجم الفيديو {MAX_UPLOAD // 1024 // 1024} ميجابايت")
                out.write(data)
    except Exception:
        target.unlink(missing_ok=True)
        raise
    finally:
        await video.close()
    if not size:
        target.unlink(missing_ok=True)
        raise HTTPException(400, "ملف الفيديو فارغ")
    now = iso()
    with connect_db() as db:
        db.execute("INSERT INTO posts(id,title,description,scheduled_at,video_path,video_name,video_size,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                   (post_id, title, description, iso(moment), str(target.resolve()), safe_name, size, "queued", now, now))
        row = db.execute("SELECT * FROM posts WHERE id=?", (post_id,)).fetchone()
    return normalize_post(row)


@app.patch("/api/posts/{post_id}")
def update_post(post_id: str, payload: PostUpdate) -> dict[str, Any]:
    moment = payload.scheduled_at
    if moment.tzinfo is None:
        moment = moment.astimezone()
    moment = moment.astimezone(timezone.utc)
    if moment <= utcnow():
        raise HTTPException(400, "اختر موعدًا قادمًا")
    with connect_db() as db:
        row = db.execute("SELECT * FROM posts WHERE id=?", (post_id,)).fetchone()
        if not row:
            raise HTTPException(404, "المنشور غير موجود")
        if row["status"] not in ("queued", "retry"):
            raise HTTPException(409, "لا يمكن تعديل منشور تم إرساله إلى سناب شات")
        db.execute("UPDATE posts SET title=?,description=?,scheduled_at=?,updated_at=? WHERE id=?", (payload.title.strip(), payload.description.strip(), iso(moment), iso(), post_id))
        row = db.execute("SELECT * FROM posts WHERE id=?", (post_id,)).fetchone()
    return normalize_post(row)


@app.delete("/api/posts/{post_id}")
async def delete_post(post_id: str) -> dict[str, str]:
    with connect_db() as db:
        row = db.execute("SELECT * FROM posts WHERE id=?", (post_id,)).fetchone()
        if not row:
            raise HTTPException(404, "المنشور غير موجود")
        if row["snap_id"]:
            if row["status"] != "scheduled" or datetime.fromisoformat(row["scheduled_at"].replace("Z", "+00:00")) <= utcnow():
                raise HTTPException(409, "هذا Spotlight لم يعد قابلًا للإلغاء من لوحة وهج")
            claimed = db.execute("UPDATE posts SET status='canceling',updated_at=? WHERE id=? AND status='scheduled'", (iso(), post_id)).rowcount
        else:
            if row["status"] not in ("queued", "retry", "failed"):
                raise HTTPException(409, "يجري إرسال هذا المنشور الآن؛ حاول الإلغاء بعد اكتمال الإرسال")
            claimed = db.execute("UPDATE posts SET status='canceling',updated_at=? WHERE id=? AND status=?", (iso(), post_id, row["status"])).rowcount
        if not claimed:
            raise HTTPException(409, "تغيرت حالة المنشور؛ حدّث القائمة وحاول مجددًا")
    if row["snap_id"]:
        profile = get_meta("profile_id") or os.getenv("SNAP_PROFILE_ID", "").strip()
        try:
            check_snap_response(await snap_request("DELETE", f"/v1/public_profiles/{profile}/spotlights/{row['snap_id']}"))
        except Exception as exc:
            with connect_db() as db:
                db.execute("UPDATE posts SET status='scheduled',updated_at=? WHERE id=? AND status='canceling'", (iso(), post_id))
            raise HTTPException(502, f"تعذر إلغاء الجدولة في سناب شات: {exc}") from exc
    with connect_db() as db:
        db.execute("DELETE FROM posts WHERE id=? AND status='canceling'", (post_id,))
    Path(row["video_path"]).unlink(missing_ok=True)
    return {"status": "deleted"}


@app.post("/api/posts/{post_id}/retry")
def retry_post(post_id: str) -> dict[str, str]:
    if not public_status()["connected"]:
        raise HTTPException(409, "اربط حساب سناب شات أولًا")
    with connect_db() as db:
        row = db.execute("SELECT * FROM posts WHERE id=?", (post_id,)).fetchone()
        if not row:
            raise HTTPException(404, "المنشور غير موجود")
        if row["status"] != "failed":
            raise HTTPException(409, "إعادة المحاولة متاحة للمنشورات التي فشل نشرها")
        db.execute("UPDATE posts SET status='retry',last_error=NULL,updated_at=? WHERE id=?", (iso(), post_id))
    return {"status": "queued"}


@app.get("/api/auth/snap")
def snap_login() -> RedirectResponse:
    client_id = os.getenv("SNAP_CLIENT_ID", "").strip()
    redirect_uri = os.getenv("SNAP_REDIRECT_URI", "").strip()
    if not client_id or not redirect_uri:
        raise HTTPException(503, "أضف بيانات OAuth من سناب إلى ملف الإعدادات أولًا")
    state = secrets.token_urlsafe(32)
    with connect_db() as db:
        db.execute("DELETE FROM oauth_states WHERE created_at<?", (int(time.time()) - 900,))
        db.execute("INSERT INTO oauth_states(state,created_at) VALUES(?,?)", (state, int(time.time())))
    query = urlencode({"response_type": "code", "client_id": client_id, "redirect_uri": redirect_uri, "scope": "snapchat-profile-api", "state": state})
    return RedirectResponse(f"https://accounts.snapchat.com/login/oauth2/authorize?{query}", status_code=302)


@app.get("/api/auth/callback")
async def snap_callback(code: str = "", state: str = "", error: str = "") -> RedirectResponse:
    base = os.getenv("APP_BASE_URL", "http://localhost:8000").rstrip("/")
    if error:
        return RedirectResponse(f"{base}/?snap_error=authorization_denied")
    if not code or not state:
        return RedirectResponse(f"{base}/?snap_error=missing_authorization")
    with connect_db() as db:
        valid = db.execute("SELECT state FROM oauth_states WHERE state=? AND created_at>=?", (state, int(time.time()) - 900)).fetchone()
        db.execute("DELETE FROM oauth_states WHERE state=?", (state,))
    if not valid:
        return RedirectResponse(f"{base}/?snap_error=invalid_state")
    form = {"grant_type": "authorization_code", "code": code,
            "redirect_uri": os.getenv("SNAP_REDIRECT_URI", ""), "client_id": os.getenv("SNAP_CLIENT_ID", ""),
            "client_secret": os.getenv("SNAP_CLIENT_SECRET", "")}
    try:
        async with httpx.AsyncClient(timeout=35) as client:
            resp = await client.post(SNAP_TOKEN_URL, data=form)
        if resp.is_error:
            print(f"Snap OAuth exchange failed ({resp.status_code}): {resp.text[:500]}", flush=True)
            return RedirectResponse(f"{base}/?snap_error=token_exchange")
        data = resp.json()
        save_secret("access_token", data["access_token"])
        if data.get("refresh_token"):
            save_secret("refresh_token", data["refresh_token"])
        set_meta("token_expires_at", str(int(time.time()) + int(data.get("expires_in", 3600))))
        profile_response = check_snap_response(await snap_request("GET", "/v1/public_profiles/my_profile"))
        profile = profile_response.get("public_profile", {})
        if not profile.get("id"):
            return RedirectResponse(f"{base}/?snap_error=profile_lookup")
        set_meta("profile_id", profile["id"])
        set_meta("profile_name", profile.get("display_name") or profile.get("snap_user_name") or "Snapchat")
        return RedirectResponse(f"{base}/?snap_connected=1")
    except Exception as exc:
        print(f"Snap OAuth callback failed: {exc}", flush=True)
        return RedirectResponse(f"{base}/?snap_error=configuration")


@app.post("/api/auth/disconnect")
def disconnect_snap() -> dict[str, str]:
    with connect_db() as db:
        db.execute("DELETE FROM secrets")
        db.execute("DELETE FROM app_meta WHERE name IN ('token_expires_at','profile_id','profile_name')")
    return {"status": "disconnected"}


@app.get("/api/posts/{post_id}/video")
def video_file(post_id: str) -> FileResponse:
    with connect_db() as db:
        row = db.execute("SELECT video_path,video_name FROM posts WHERE id=?", (post_id,)).fetchone()
    if not row or not Path(row["video_path"]).exists():
        raise HTTPException(404, "الفيديو غير موجود")
    return FileResponse(row["video_path"], media_type="video/mp4", filename=row["video_name"])


@app.get("/")
def index() -> FileResponse:
    return FileResponse(ROOT / "index.html")
