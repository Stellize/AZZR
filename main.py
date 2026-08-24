"""
AZZR — Digital Preservation & Online Archive System
FastAPI Application Entry Point

รันด้วยคำสั่ง:
    uvicorn main:app --host 0.0.0.0 --port 8000 --reload

หรือ:
    python main.py

ระบบ:
- SQLite (WAL mode) ผ่าน SQLAlchemy 2.0 ORM
- Jinja2 + Tailwind CSS (CDN) + Vanilla JS
- JWT Session Cookie + CSRF + bcrypt
- Integrity Scanner (SHA-256) แบบ BackgroundTasks
- Storage Abstraction: ฐานข้อมูลเก็บ Relative Path + UUID เท่านั้น
"""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from core.config import ensure_directories, get_settings
from database import initialize_database
from routers import admin, archive, auth

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-7s | %(name)s | %(message)s",
)
logger = logging.getLogger("azzr")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """รันตอน startup: สร้างโฟลเดอร์, ตาราง, และ admin คนแรก"""
    settings = get_settings()
    ensure_directories(settings)
    initialize_database()
    logger.info("AZZR พร้อมใช้งาน — Storage Root: %s", settings.storage_root)
    logger.info("ฐานข้อมูล: %s", settings.DATABASE_URL)
    yield
    logger.info("AZZR ปิดระบบเรียบร้อย")


settings = get_settings()
app = FastAPI(
    title="AZZR — Digital Preservation & Online Archive System",
    description="ระบบคลังเอกสารและไฟล์ออนไลน์ พร้อม SHA-256 Integrity Engine, "
    "RBAC & Conditional Access, Storage Relocation Resilience",
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/api/docs",
    openapi_url="/api/openapi.json",
)

# ---------------------------------------------------------------------------
# Static files (CSS/JS ฝั่งเราเอง)
# ---------------------------------------------------------------------------
STATIC_DIR = Path(__file__).resolve().parent / "static"
STATIC_DIR.mkdir(exist_ok=True)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

# ---------------------------------------------------------------------------
# Routers
# ---------------------------------------------------------------------------
app.include_router(auth.router)
app.include_router(archive.router)
app.include_router(admin.router)


# ---------------------------------------------------------------------------
# Error handling & Security headers
# ---------------------------------------------------------------------------

@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    """เพิ่ม Security Headers ให้ทุก response"""
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com; "
        "style-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com; "
        "img-src 'self' data: blob:; "
        "media-src 'self' blob:; "
        "font-src 'self' data:; "
        "object-src 'self'; "
        "frame-ancestors 'self'; "
        "base-uri 'self'",
    )
    return response


@app.exception_handler(404)
async def not_found_handler(request: Request, exc):
    """หน้า 404 แบบ HTML ธรรมดา (กัน JSON leak ต่อผู้ใช้ทั่วไป)"""
    from core.web import render

    return render(request, "404.html", {"page_title": "ไม่พบหน้า"}, status_code=404)


@app.exception_handler(403)
async def forbidden_handler(request: Request, exc):
    """หน้า 403 สำหรับผู้ใช้ที่ไม่มีสิทธิ์"""
    from core.web import render

    return render(request, "403.html", {"page_title": "ไม่มีสิทธิ์"}, status_code=403)


@app.exception_handler(401)
async def unauthorized_handler(request: Request, exc):
    """401: ยังไม่ login — พาไปหน้า login"""
    from fastapi.responses import RedirectResponse

    return RedirectResponse(url="/auth/login", status_code=303)


@app.get("/health")
def health_check():
    """Health check สำหรับ monitoring / uptime probe"""
    from database import SessionLocal

    db_ok = True
    try:
        db = SessionLocal()
        db.execute(__import__("sqlalchemy").text("SELECT 1"))
        db.close()
    except Exception:  # noqa: BLE001
        db_ok = False
    return {
        "status": "ok" if db_ok else "degraded",
        "app": settings.APP_NAME,
        "version": "1.0.0",
        "storage_root": str(settings.storage_root),
        "database": "ok" if db_ok else "error",
    }


@app.get("/api/ping")
def api_ping():
    """Ping API สำหรับทดสอบว่าเซิร์ฟเวอร์ทำงาน"""
    return {"pong": True, "time": __import__("datetime").datetime.utcnow().isoformat()}


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=False)
