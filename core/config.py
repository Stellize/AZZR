"""
AZZR — Core Configuration
โหลดค่าคอนฟิกทั้งหมดจากไฟล์ .env (ผ่าน pydantic-settings)
และสร้างโฟลเดอร์เริ่มต้น (Storage Root) ให้อัตโนมัติเมื่อระบบเริ่มทำงาน

จุดออกแบบที่สำคัญ:
- STORAGE_ROOT_PATH เป็นค่าเดียวที่ต้องแก้เมื่อย้ายพื้นที่จัดเก็บ
  ฐานข้อมูลเก็บเฉพาะ Relative Path + UUID ดังนั้นการย้ายไดรฟ์
  (เช่น D:\ -> E:\) ไม่จำเป็นต้องแก้ข้อมูลในฐานข้อมูลแม้แต่บรรทัดเดียว
"""
from __future__ import annotations

import logging
import secrets
from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger("azzr.config")

# ค่า SECRET_KEY ที่ถือว่า "ยังไม่ได้ตั้ง" — ถ้าเจอค่าเหล่านี้ระบบจะสุ่มใหม่ชั่วคราว
_INSECURE_SECRETS = {
    "",
    "change-me",
    "please-change-me",
    "changeme",
    "secret",
    "please-change-this-to-a-long-random-string",
}


class Settings(BaseSettings):
    """ค่าคอนฟิกทั้งหมดของระบบ AZZR (โหลดจาก .env / environment variables)"""

    # ------------------------------------------------------------- ทั่วไป
    APP_NAME: str = "AZZR"
    APP_DESCRIPTION: str = "Digital Preservation & Online Archive System"
    APP_ENV: str = "production"
    DEBUG: bool = False

    # ------------------------------------------------------- ความปลอดภัย
    SECRET_KEY: str = "change-me"
    SESSION_COOKIE_NAME: str = "azzr_session"
    SESSION_MAX_AGE_SECONDS: int = 60 * 60 * 12  # 12 ชั่วโมง
    COOKIE_SECURE: bool = False                  # ตั้ง True เมื่อใช้ HTTPS
    FLASH_COOKIE_NAME: str = "azzr_flash"

    # --------------------------------------------- พื้นที่จัดเก็บ (Storage)
    # *** จุดสำคัญของระบบ ***
    # ระบบเก็บเฉพาะ Relative Path (เช่น 2026/08/3f2a.../report.pdf) ในฐานข้อมูล
    # การย้ายโฟลเดอร์ทั้งหมดไปไดรฟ์/เซิร์ฟเวอร์ใหม่ = แก้ค่านี้ค่าเดียว
    STORAGE_ROOT_PATH: str = "./storage"

    # ------------------------------------------------------------ ฐานข้อมูล
    DATABASE_URL: str = "sqlite:///./azzr.db"

    # ---------------------------------------------- ขนาดไฟล์ / ชิ้นส่วนอ่าน
    UPLOAD_MAX_SIZE_MB: int = 2048
    HASH_CHUNK_SIZE: int = 1024 * 1024     # 1 MB ต่อ chunk สำหรับ SHA-256
    STREAM_CHUNK_SIZE: int = 256 * 1024    # 256 KB ต่อ chunk สำหรับส่งไฟล์

    # ----------------------------------------- บัญชีผู้ดูแลระบบเริ่มต้น
    DEFAULT_ADMIN_USERNAME: str = "admin"
    DEFAULT_ADMIN_PASSWORD: str = "admin123"
    DEFAULT_ADMIN_EMAIL: str = "admin@azzr.local"

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    @property
    def storage_root(self) -> Path:
        """Absolute path ของ Storage Root (resolve ทุกครั้งที่เรียกใช้)"""
        return Path(self.STORAGE_ROOT_PATH).expanduser().resolve()

    @property
    def upload_max_bytes(self) -> int:
        """ขีดจำกัดขนาดไฟล์อัปโหลดในหน่วย bytes"""
        return self.UPLOAD_MAX_SIZE_MB * 1024 * 1024


@lru_cache
def get_settings() -> Settings:
    """Singleton: โหลด Settings ครั้งเดียวต่อ process (cache ตลอดอายุการรัน)"""
    settings = Settings()
    if settings.SECRET_KEY.strip().lower() in _INSECURE_SECRETS:
        settings.SECRET_KEY = secrets.token_urlsafe(48)
        logger.warning(
            "SECRET_KEY ยังไม่ได้กำหนดใน .env -> สุ่มค่าชั่วคราวให้อัตโนมัติ "
            "(session ทั้งหมดจะถูกยกเลิกทุกครั้งที่รีสตาร์ทโปรแกรม "
            "กรุณากำหนด SECRET_KEY ที่แน่นอนในไฟล์ .env)"
        )
    return settings


def ensure_directories(settings: Settings | None = None) -> None:
    """สร้างโฟลเดอร์ที่จำเป็นทั้งหมดหากยังไม่มี (Storage Root)"""
    settings = settings or get_settings()
    settings.storage_root.mkdir(parents=True, exist_ok=True)
    logger.info("Storage root พร้อมใช้งาน: %s", settings.storage_root)
