"""
AZZR — Security Layer
ประกอบด้วย:
1. Password hashing / verification ผ่าน Passlib (bcrypt)
2. JWT (HS256) สำหรับ Session Cookie + Payload helper
3. Path Traversal Guard (canonicalize + resolve + prefix check) — กัน LFI 100%
4. CSRF Token สำหรับฟอร์มทุกตัว
5. Flash message (ผ่าน Signed Cookie) สำหรับแจ้งเตือนหลัง redirect
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import secrets
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi import Request, Response
from jose import JWTError, jwt
from passlib.context import CryptContext

from core.config import get_settings

logger = logging.getLogger("azzr.security")

# ============================================================================
# 1. Password Hashing (bcrypt)
# ============================================================================

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

ALGORITHM = "HS256"


def hash_password(password: str) -> str:
    """สร้าง bcrypt hash จากรหัสผ่าน (salt อัตโนมัติ)"""
    return pwd_context.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """ตรวจสอบรหัสผ่าน plain กับ bcrypt hash — คืน True/False เสมอ ไม่ raise"""
    if not plain_password or not hashed_password:
        return False
    try:
        return pwd_context.verify(plain_password, hashed_password)
    except (ValueError, TypeError) as exc:
        logger.warning("Password verification ล้มเหลว: %s", exc)
        return False


# ============================================================================
# 2. JWT Session (Signed Cookie)
# ============================================================================

def create_session_token(user_id: int, role: str, username: str) -> str:
    """
    สร้าง JWT (HS256) สำหรับ session ของผู้ใช้
    ประกอบด้วย user_id, role, username และเวลาหมดอายุ
    """
    settings = get_settings()
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user_id),
        "role": role,
        "username": username,
        "iat": int(now.timestamp()),
        "exp": int(now.timestamp()) + settings.SESSION_MAX_AGE_SECONDS,
        "type": "session",
    }
    return jwt.encode(payload, settings.SECRET_KEY, algorithm=ALGORITHM)


def decode_session_token(token: str) -> dict[str, Any] | None:
    """ถอดรหัส JWT session — คืน payload ถ้าถูกต้อง ไม่งั้นคืน None"""
    if not token:
        return None
    settings = get_settings()
    try:
        payload = jwt.decode(token, settings.SECRET_KEY, algorithms=[ALGORITHM])
        if payload.get("type") != "session":
            return None
        return payload
    except JWTError:
        return None


def set_session_cookie(response: Response, token: str) -> None:
    """เขียน JWT session cookie ลง response"""
    settings = get_settings()
    response.set_cookie(
        key=settings.SESSION_COOKIE_NAME,
        value=token,
        max_age=settings.SESSION_MAX_AGE_SECONDS,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite="lax",
        path="/",
    )


def _delete_cookie(response: Response, key: str) -> None:
    """
    ลบ cookie ด้วยวิธีที่ปลอดภัยข้ามแพลตฟอร์ม:
    - ไม่ใช้ response.delete_cookie() เพราะ Python 3.11 http.cookies
      ตีความ expires=0 (int) เป็น 'เวลาปัจจุบัน' (ไม่ใช่อดีต)
      ทำให้ curl/เบราว์เซอร์บางตัวไม่ถือว่าคุกกี้หมดอายุ -> ลบไม่สำเร็จ
    - กำหนด expires เป็น datetime ในอดีต + Max-Age=0 + flags ตรงกับตอน set
    """
    settings = get_settings()
    response.set_cookie(
        key=key,
        value="",
        max_age=0,
        expires=datetime(1970, 1, 1, 0, 0, 0, tzinfo=timezone.utc),
        path="/",
        secure=settings.COOKIE_SECURE,
        httponly=True,
        samesite="lax",
    )


def clear_session_cookie(response: Response) -> None:
    """ลบ session cookie (logout)"""
    settings = get_settings()
    _delete_cookie(response, settings.SESSION_COOKIE_NAME)


def get_session_user(request: Request) -> dict[str, Any] | None:
    """อ่านผู้ใช้ปัจจุบันจาก session cookie — คืน payload dict หรือ None"""
    settings = get_settings()
    token = request.cookies.get(settings.SESSION_COOKIE_NAME)
    return decode_session_token(token)


# ============================================================================
# 3. Path Traversal Guard (กัน LFI / Path Traversal 100%)
# ============================================================================

def is_safe_relative_path(rel_path: str) -> bool:
    """
    ตรวจสอบว่า rel_path เป็น Relative Path ที่ปลอดภัยหรือไม่:
    - ต้องเป็น relative (ห้ามขึ้นต้น / หรือมี drive letter)
    - ห้ามมีส่วนประกอบ '..' หรือ '.' (ยกเว้นจุดในชื่อไฟล์ เช่น report.final.pdf)
    - ต้องไม่ว่างเปล่า
    """
    if not rel_path or not isinstance(rel_path, str):
        return False
    # ห้าม absolute path: /xxx, D:\, \\server\share
    if rel_path.startswith("/") or rel_path.startswith("\\"):
        return False
    if len(rel_path) >= 2 and rel_path[1] == ":":
        return False
    # แยกส่วนประกอบด้วยทั้ง / และ \
    normalized = rel_path.replace("\\", "/")
    parts = normalized.split("/")
    if any(part in ("..", "") for part in parts):
        return False
    if parts[0] == ".":
        return False
    return True


def resolve_under_root(storage_root: Path, rel_path: str) -> Path | None:
    """
    แปลง Relative Path ให้เป็น Absolute Path ภายใต้ storage_root อย่างปลอดภัย
    - canonicalize ด้วย .resolve() เพื่อไล่ symlink/.. ให้หมด
    - ตรวจสอบ prefix ว่า path สุดท้ายยังอยู่ใต้ storage_root จริง ๆ

    คืน Path ถ้าปลอดภัย, คืน None ถ้า rel_path ไม่ปลอดภัย
    """
    if not is_safe_relative_path(rel_path):
        return None
    root = Path(storage_root).expanduser().resolve()
    candidate = root / rel_path
    try:
        resolved = candidate.resolve()
    except (OSError, RuntimeError):
        try:
            resolved = candidate.resolve(strict=False)
        except (OSError, RuntimeError):
            return None
    if resolved != root and root not in resolved.parents:
        logger.warning("Path traversal ถูกบล็อก: %r", rel_path)
        return None
    return resolved


def safe_join(storage_root: Path, rel_path: str) -> Path:
    """
    safe_join สำหรับจุดที่รู้ว่าปลอดภัยแล้ว — จะ raise ValueError
    ทันทีถ้า rel_path หลุดออกนอก storage_root (ใช้ในส่วนเขียนไฟล์)
    """
    resolved = resolve_under_root(storage_root, rel_path)
    if resolved is None:
        raise ValueError(f"Unsafe path: {rel_path!r}")
    return resolved


# ============================================================================
# 4. CSRF Token (Double-Submit Cookie + HMAC Signature)
# ============================================================================

def _csrf_sign(settings, value: str) -> str:
    """เซ็นค่า CSRF ด้วย HMAC-SHA256 + SECRET_KEY"""
    digest = hmac.new(
        settings.SECRET_KEY.encode("utf-8"),
        value.encode("utf-8"),
        hashlib.sha256,
    ).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii")


def _csrf_verify(settings, value: str, signature: str) -> bool:
    """ตรวจสอบค่า CSRF กับลายเซ็น (constant-time compare)"""
    expected = _csrf_sign(settings, value)
    try:
        return hmac.compare_digest(expected, signature)
    except TypeError:
        return False


def generate_csrf_token(request: Request) -> str:
    """
    สร้าง/อ่าน CSRF token (double-submit pattern):
    - สุ่ม token เก็บใน cookie (httponly, เซ็นด้วย SECRET_KEY)
    - template ฝัง token นี้ลงในทุกฟอร์ม; ฝั่งเซิร์ฟเวอร์เทียบค่าใน cookie
    """
    token = request.cookies.get("azzr_csrf")
    if token:
        return token
    token = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")
    request.state._azzr_csrf_new = token
    return token


def validate_csrf(request: Request, form_token: str | None) -> bool:
    """ตรวจสอบ CSRF token จากฟอร์ม เทียบกับ cookie + ลายเซ็น HMAC"""
    settings = get_settings()
    cookie_token = request.cookies.get("azzr_csrf")
    if not cookie_token or not form_token:
        return False
    if not hmac.compare_digest(cookie_token, form_token):
        return False
    sig = request.cookies.get("azzr_csrf_sig", "")
    return _csrf_verify(settings, cookie_token, sig)


def set_csrf_cookies(response: Response, request: Request) -> None:
    """เขียน CSRF cookie + signature ลง response (เรียกตอน render ทุกครั้ง)"""
    settings = get_settings()
    token = getattr(request.state, "_azzr_csrf_new", None) or generate_csrf_token(request)
    sig = _csrf_sign(settings, token)
    response.set_cookie(
        key="azzr_csrf",
        value=token,
        max_age=settings.SESSION_MAX_AGE_SECONDS,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite="lax",
        path="/",
    )
    response.set_cookie(
        key="azzr_csrf_sig",
        value=sig,
        max_age=settings.SESSION_MAX_AGE_SECONDS,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite="lax",
        path="/",
    )


# ============================================================================
# 5. Flash Message (Signed Cookie — ผู้ใช้ปลอมแปลงไม่ได้)
# ============================================================================

def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii")


def _b64d(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data.encode("ascii") + padding.encode("ascii"))


def _flash_signature(settings, body: str) -> str:
    return hmac.new(
        settings.SECRET_KEY.encode("utf-8"), body.encode("ascii"), hashlib.sha256
    ).hexdigest()


def flash_message(response: Response, message: str, category: str = "info") -> None:
    """เก็บ flash message ลง cookie (เซ็น HMAC-SHA256 ด้วย SECRET_KEY)"""
    settings = get_settings()
    payload = {"messages": [{"category": category, "message": message}], "ts": int(time.time())}
    body = _b64e(json.dumps(payload).encode("utf-8"))
    sig = _flash_signature(settings, body)
    response.set_cookie(
        key=settings.FLASH_COOKIE_NAME,
        value=f"{body}.{sig}",
        max_age=60,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite="lax",
        path="/",
    )


def read_flash(request: Request) -> list[dict[str, str]]:
    """อ่าน flash messages จาก cookie (ตรวจสอบลายเซ็น) — ยังไม่ลบ cookie"""
    settings = get_settings()
    raw = request.cookies.get(settings.FLASH_COOKIE_NAME)
    if not raw or "." not in raw:
        return []
    body, sig = raw.rsplit(".", 1)
    expected = _flash_signature(settings, body)
    if not hmac.compare_digest(expected, sig):
        logger.warning("Flash cookie signature ไม่ตรง — ถูกละเลย")
        return []
    try:
        payload = json.loads(_b64d(body).decode("utf-8"))
        messages = payload.get("messages", [])
        if not isinstance(messages, list):
            return []
        return [
            {"category": str(m.get("category", "info")), "message": str(m.get("message", ""))}
            for m in messages
            if isinstance(m, dict)
        ]
    except (ValueError, UnicodeDecodeError, TypeError):
        return []


def clear_flash_cookie(response: Response) -> None:
    """ลบ flash cookie (เรียกหลัง render เสร็จ)"""
    settings = get_settings()
    _delete_cookie(response, settings.FLASH_COOKIE_NAME)


def consume_flash(request: Request, response: Response) -> list[dict[str, str]]:
    """อ่าน flash พร้อมลบ cookie ทันที"""
    messages = read_flash(request)
    clear_flash_cookie(response)
    return messages


# ============================================================================
# 6. Helpers อื่น ๆ
# ============================================================================

def human_bytes(num: int | float) -> str:
    """แปลงขนาดไฟล์เป็นข้อความอ่านง่าย (B/KB/MB/GB/TB)"""
    num = float(num)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if num < 1024.0 or unit == "TB":
            if unit == "B":
                return f"{int(num)} {unit}"
            return f"{num:.1f} {unit}"
        num /= 1024.0
    return f"{num:.1f} TB"


def parse_embargo_date(raw: str) -> datetime | None:
    """
    แปลงค่า datetime-local จากฟอร์ม HTML เป็น datetime (UTC)
    รองรับทั้ง 'YYYY-MM-DDTHH:MM' และ 'YYYY-MM-DD' — คืน None ถ้าไม่ถูกต้อง
    """
    if not raw:
        return None
    raw = raw.strip()
    for fmt in ("%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            dt = datetime.strptime(raw, fmt)
            # คืนเป็น naive UTC (ตัด tz ออก) ให้สอดคล้องกับค่าในฐานข้อมูล
            return dt.replace(tzinfo=None)
        except ValueError:
            continue
    return None


def now_utc() -> datetime:
    """
    เวลาปัจจุบันแบบ UTC (naive)
    ใช้ naive เพื่อให้เทียบกับค่าที่ SQLite คืนจากคอลัมน์ DateTime ได้
    (SQLAlchemy/SQLite ไม่เก็บ timezone — คืนค่า naive เสมอ)
    """
    return datetime.utcnow()


def embargo_remaining(embargo_until) -> int:
    """จำนวนวัน/วินาทีที่เหลือจนกว่าจะปลด Embargo (0 = ปลดแล้ว)"""
    if embargo_until is None:
        return 0
    remaining = embargo_until - now_utc()
    if isinstance(remaining, timedelta):
        return max(int(remaining.total_seconds()), 0)
    return 0
