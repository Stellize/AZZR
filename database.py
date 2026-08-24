"""
AZZR — Database Layer
- SQLAlchemy 2.0 (Declarative Base + Session)
- SQLite พร้อม WAL mode (ประสิทธิภาพสูงสำหรับ read-heavy)
- รองรับการเปลี่ยนเป็น PostgreSQL ได้โดยเปลี่ยน DATABASE_URL ใน .env
- auto_create_schema() สำหรับสร้างตาราง + admin คนแรก
"""
from __future__ import annotations

import logging

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from core.config import get_settings

logger = logging.getLogger("azzr.database")


class Base(DeclarativeBase):
    """Base class สำหรับ ORM Models ทั้งหมด"""


def _build_engine() -> Engine:
    """สร้าง SQLAlchemy Engine ตาม DATABASE_URL (SQLite default)"""
    settings = get_settings()
    url = settings.DATABASE_URL
    connect_args: dict = {}
    if url.startswith("sqlite"):
        connect_args["check_same_thread"] = False
        connect_args["timeout"] = 30
    engine = create_engine(
        url,
        echo=settings.DEBUG,
        future=True,
        connect_args=connect_args,
        pool_pre_ping=True,
    )
    if url.startswith("sqlite"):
        _configure_sqlite(engine)
    return engine


def _configure_sqlite(engine: Engine) -> None:
    """
    เปิดใช้งาน SQLite features ที่จำเป็น:
    - WAL mode: อ่าน/เขียนพร้อมกันได้โดยไม่ล็อกทั้งฐานข้อมูล
    - foreign_keys: บังคับความสัมพันธ์ของตาราง
    - busy_timeout: รอแทนการตอบ error ทันทีเมื่อมีการล็อกช่วงสั้น ๆ
    """

    @event.listens_for(engine, "connect")
    def _set_sqlite_pragma(dbapi_connection, connection_record):  # noqa: ANN001
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA busy_timeout=30000")
        cursor.execute("PRAGMA synchronous=NORMAL")
        cursor.close()

    # เปิด WAL ตั้งแต่ตอนสร้างไฟล์ (เผื่อกรณี engine ถูก dispose)
    try:
        with engine.connect() as conn:
            conn.execute(__import__("sqlalchemy").text("PRAGMA journal_mode=WAL"))
    except Exception:  # noqa: BLE001
        logger.debug("PRAGMA WAL ถูกตั้งผ่าน event connect แล้ว")


engine = _build_engine()
SessionLocal = sessionmaker(
    bind=engine, autocommit=False, autoflush=False, expire_on_commit=False
)


def get_db():
    """FastAPI Dependency: yield session และปิดให้อัตโนมัติ"""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    """สร้างตารางทั้งหมด (CREATE TABLE IF NOT EXISTS ผ่าน metadata)"""
    import models  # noqa: F401 — ต้อง import เพื่อให้ models ลงทะเบียนกับ Base

    Base.metadata.create_all(bind=engine)
    logger.info("Schema ถูกตรวจสอบ/สร้างเรียบร้อยแล้ว (SQLite WAL mode)")


def create_default_admin(db: Session) -> None:
    """สร้างบัญชี ADMIN คนแรกถ้ายังไม่มี (จากค่า .env)"""
    from models import User

    settings = get_settings()
    existing = db.query(User).filter(User.username == settings.DEFAULT_ADMIN_USERNAME).first()
    if existing:
        return
    from core.security import hash_password

    admin = User(
        username=settings.DEFAULT_ADMIN_USERNAME,
        password_hash=hash_password(settings.DEFAULT_ADMIN_PASSWORD),
        email=settings.DEFAULT_ADMIN_EMAIL,
        full_name="System Administrator",
        role="ADMIN",
        is_active=True,
    )
    db.add(admin)
    db.commit()
    logger.info(
        "สร้างบัญชีผู้ดูแลระบบเริ่มต้น: %s (รหัสผ่านเริ่มต้นอยู่ใน .env)",
        settings.DEFAULT_ADMIN_USERNAME,
    )


def initialize_database() -> None:
    """เรียกครั้งเดียวตอน app startup: สร้าง schema + admin + ตรวจสอบ storage"""
    from core.config import ensure_directories

    ensure_directories()
    init_db()
    db = SessionLocal()
    try:
        create_default_admin(db)
    finally:
        db.close()
