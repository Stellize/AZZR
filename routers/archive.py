"""
AZZR — Archive Router (Public Web UI)
- GET  /            : Public Archive View (ค้นหา/กรอง + รายการไฟล์)
- GET  /item/{id}   : File Detail View (Metadata + Previewer + SHA-256)
- GET  /preview/{id}: สตรีมไฟล์สำหรับ Preview (Range Request)
- GET  /download/{id}: ดาวน์โหลดไฟล์ (Force download, Range Request)
- GET  /thumbnail/{id}: ภาพขนาดเล็กสำหรับรายการไฟล์ (เฉพาะ image)
"""
from __future__ import annotations

import os
from datetime import datetime
from urllib.parse import quote

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse, Response, StreamingResponse
from sqlalchemy import func, or_
from sqlalchemy.orm import Session, selectinload

from core.config import get_settings
from core.security import get_session_user
from core.storage import (
    file_size,
    guess_mime_type,
    parse_range_header,
    preview_type_for,
    resolve_or_none,
    stream_file_chunks,
    stream_file_range,
)
from core.web import render
from database import get_db
from models import ArchiveItem, IntegrityLog, Tag
from services.auth_service import (
    can_view_item,
    current_user_optional,
    ensure_can_view,
    get_accessible_items,
)

router = APIRouter(tags=["archive"])

PAGE_SIZE = 12


def _item_query(db: Session):
    """Query พื้นฐานพร้อม eager-load tags/allowed_users"""
    return db.query(ArchiveItem).options(
        selectinload(ArchiveItem.tags), selectinload(ArchiveItem.allowed_users)
    )


# ---------------------------------------------------------------------------
# Public Archive View (หน้าแรก)
# ---------------------------------------------------------------------------

@router.get("/", response_class=Response)
def archive_home(
    request: Request,
    q: str = "",
    category: str = "",
    tag: str = "",
    visibility: str = "",
    sort: str = "newest",
    page: int = 1,
    db: Session = Depends(get_db),
):
    """หน้า Public Archive — ค้นหา Full-text (ชื่อ/หมวดหมู่/คำอธิบาย/แท็ก) + กรอง"""
    user = current_user_optional(request, db)

    query = get_accessible_items(db, user, _item_query(db))

    # --- Full-text search ---
    if q.strip():
        pattern = f"%{q.strip()}%"
        query = query.filter(
            or_(
                ArchiveItem.title.ilike(pattern),
                ArchiveItem.original_filename.ilike(pattern),
                ArchiveItem.description.ilike(pattern),
                ArchiveItem.category.ilike(pattern),
                ArchiveItem.tags.any(Tag.name.ilike(pattern)),
            )
        )

    # --- ตัวกรอง ---
    if category.strip():
        query = query.filter(ArchiveItem.category == category.strip())
    if tag.strip():
        query = query.filter(ArchiveItem.tags.any(Tag.name == tag.strip()))
    if visibility.strip():
        vis = visibility.strip().upper()
        if vis == "EMBARGO-ACTIVE":
            now = datetime.utcnow()
            query = query.filter(
                ArchiveItem.visibility == "EMBARGO", ArchiveItem.embargo_until > now
            )
        elif vis in ("PUBLIC", "RESTRICTED", "EMBARGO"):
            query = query.filter(ArchiveItem.visibility == vis)

    # --- เรียงลำดับ ---
    if sort == "oldest":
        query = query.order_by(ArchiveItem.created_at.asc())
    elif sort == "name":
        query = query.order_by(ArchiveItem.title.asc())
    elif sort == "size":
        query = query.order_by(ArchiveItem.size_bytes.desc())
    else:
        query = query.order_by(ArchiveItem.created_at.desc())

    # --- Pagination ---
    page = max(page, 1)
    total = query.count()
    total_pages = max((total + PAGE_SIZE - 1) // PAGE_SIZE, 1)
    page = min(page, total_pages)
    items = (
        query.offset((page - 1) * PAGE_SIZE).limit(PAGE_SIZE).all()
        if total > 0
        else []
    )

    # --- ข้อมูลสำหรับ dropdown กรอง ---
    categories = [
        r[0] for r in db.query(ArchiveItem.category).distinct().all() if r[0]
    ]
    all_tags = db.query(Tag).order_by(Tag.name).all()

    return render(
        request,
        "index.html",
        {
            "page_title": "คลังเอกสารออนไลน์",
            "items": items,
            "total": total,
            "page": page,
            "total_pages": total_pages,
            "q": q,
            "category": category,
            "tag": tag,
            "visibility": visibility,
            "sort": sort,
            "categories": categories,
            "all_tags": all_tags,
            "is_authenticated": user is not None,
            "now": datetime.utcnow(),
        },
    )


# ---------------------------------------------------------------------------
# File Detail View
# ---------------------------------------------------------------------------

@router.get("/item/{item_id}", response_class=Response)
def item_detail(
    request: Request,
    item_id: str,
    db: Session = Depends(get_db),
):
    """หน้ารายละเอียดไฟล์: Metadata + Previewer + SHA-256"""
    user = current_user_optional(request, db)
    item = _item_query(db).filter(ArchiveItem.id == item_id).first()
    if item is None:
        raise HTTPException(status_code=404, detail="ไม่พบไฟล์ในคลัง")
    ensure_can_view(user, item)

    from services.auth_service import visibility_label

    actual_size = file_size(item.relative_path)
    preview = preview_type_for(item.original_filename)
    latest_log = (
        db.query(IntegrityLog)
        .filter(IntegrityLog.item_id == item.id)
        .order_by(IntegrityLog.checked_at.desc())
        .first()
    )
    integrity_history = (
        db.query(IntegrityLog)
        .filter(IntegrityLog.item_id == item.id)
        .order_by(IntegrityLog.checked_at.desc())
        .limit(10)
        .all()
    )

    return render(
        request,
        "detail.html",
        {
            "page_title": item.title,
            "item": item,
            "preview_type": preview,
            "actual_size": actual_size,
            "visibility_label": visibility_label(item.visibility, item.embargo_until),
            "latest_log": latest_log,
            "integrity_history": integrity_history,
            "can_manage": user is not None and user.role in ("ADMIN", "ARCHIVIST"),
        },
    )


# ---------------------------------------------------------------------------
# Preview Stream (Range Request supported)
# ---------------------------------------------------------------------------

@router.get("/preview/{item_id}")
def preview_file(
    request: Request,
    item_id: str,
    db: Session = Depends(get_db),
):
    """สตรีมไฟล์สำหรับ Preview ในเบราว์เซอร์ (PDF/Image/Text/Audio/Video)"""
    user = current_user_optional(request, db)
    item = _item_query(db).filter(ArchiveItem.id == item_id).first()
    if item is None:
        raise HTTPException(status_code=404, detail="ไม่พบไฟล์ในคลัง")
    ensure_can_view(user, item)

    path = resolve_or_none(item.relative_path)
    if path is None or not path.is_file():
        raise HTTPException(status_code=404, detail="ไฟล์ไม่อยู่ใน Storage Root แล้ว")

    size = path.stat().st_size
    mime = guess_mime_type(item.original_filename)
    range_header = request.headers.get("range")
    parsed = parse_range_header(range_header, size)

    if parsed is None:
        return StreamingResponse(
            stream_file_chunks(item.relative_path),
            media_type=mime,
            headers={
                "Accept-Ranges": "bytes",
                "Content-Length": str(size),
                "Cache-Control": "private, max-age=3600",
            },
        )

    start, end = parsed
    length = end - start + 1
    return StreamingResponse(
        stream_file_range(item.relative_path, start, end),
        status_code=206,
        media_type=mime,
        headers={
            "Accept-Ranges": "bytes",
            "Content-Range": f"bytes {start}-{end}/{size}",
            "Content-Length": str(length),
            "Cache-Control": "private, max-age=3600",
        },
    )


# ---------------------------------------------------------------------------
# Download (Force download + Range)
# ---------------------------------------------------------------------------

@router.get("/download/{item_id}")
def download_file(
    request: Request,
    item_id: str,
    db: Session = Depends(get_db),
):
    """ดาวน์โหลดไฟล์แบบ Streaming — ตั้ง Content-Disposition เพื่อบังคับ download"""
    user = current_user_optional(request, db)
    item = _item_query(db).filter(ArchiveItem.id == item_id).first()
    if item is None:
        raise HTTPException(status_code=404, detail="ไม่พบไฟล์ในคลัง")
    ensure_can_view(user, item)

    path = resolve_or_none(item.relative_path)
    if path is None or not path.is_file():
        raise HTTPException(status_code=404, detail="ไฟล์ไม่อยู่ใน Storage Root แล้ว")

    size = path.stat().st_size
    mime = guess_mime_type(item.original_filename)
    # RFC 5987: รองรับชื่อไฟล์ภาษาไทย/Unicode
    ascii_name = item.original_filename.encode("ascii", "ignore").decode() or "download"
    disposition = (
        f"attachment; filename=\"{ascii_name}\"; "
        f"filename*=UTF-8''{quote(item.original_filename)}"
    )

    range_header = request.headers.get("range")
    parsed = parse_range_header(range_header, size)
    if parsed is None:
        return StreamingResponse(
            stream_file_chunks(item.relative_path),
            media_type=mime,
            headers={
                "Content-Disposition": disposition,
                "Accept-Ranges": "bytes",
                "Content-Length": str(size),
                "X-Content-Type-Options": "nosniff",
            },
        )

    start, end = parsed
    length = end - start + 1
    return StreamingResponse(
        stream_file_range(item.relative_path, start, end),
        status_code=206,
        media_type=mime,
        headers={
            "Content-Disposition": disposition,
            "Accept-Ranges": "bytes",
            "Content-Range": f"bytes {start}-{end}/{size}",
            "Content-Length": str(length),
            "X-Content-Type-Options": "nosniff",
        },
    )


# ---------------------------------------------------------------------------
# Thumbnail (สำหรับรายการไฟล์)
# ---------------------------------------------------------------------------

@router.get("/thumbnail/{item_id}")
def thumbnail(
    request: Request,
    item_id: str,
    db: Session = Depends(get_db),
):
    """ภาพตัวอย่างขนาดเล็กสำหรับรายการไฟล์ (เฉพาะไฟล์ภาพ)"""
    user = current_user_optional(request, db)
    item = _item_query(db).filter(ArchiveItem.id == item_id).first()
    if item is None:
        raise HTTPException(status_code=404, detail="ไม่พบไฟล์ในคลัง")
    ensure_can_view(user, item)
    if preview_type_for(item.original_filename) != "image":
        raise HTTPException(status_code=415, detail="ไม่ใช่ไฟล์ภาพ")

    path = resolve_or_none(item.relative_path)
    if path is None or not path.is_file():
        raise HTTPException(status_code=404, detail="ไฟล์ไม่อยู่ใน Storage Root แล้ว")

    mime = guess_mime_type(item.original_filename)
    if mime == "image/svg+xml":
        # SVG ไม่รองรับ Range ดีนัก — ส่งทั้งไฟล์
        return StreamingResponse(
            stream_file_chunks(item.relative_path), media_type=mime
        )
    # สำหรับภาพจริง ส่งผ่าน FileResponse ซึ่งรองรับ Range อัตโนมัติ
    return FileResponse(path=path, media_type=mime, headers={"Cache-Control": "private, max-age=3600"})
