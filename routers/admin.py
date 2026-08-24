"""
AZZR — Admin Router
- Dashboard (สถิติ + Storage Relocation Tools + Integrity สรุป)
- การอัปโหลด (Ingestion) พร้อมกำหนด Role/Condition/Tags
- การจัดการผู้ใช้ (RBAC): สร้าง / เปลี่ยน role / เปิด-ปิดบัญชี
- Integrity: สั่งสแกน, ดูความคืบหน้า (API), ยกเลิก, ตรวจไฟล์เดียว
- SHA-256 Ledger: ตาราง + Export CSV
- API (JSON) สำหรับ AJAX: /api/integrity/progress
"""
from __future__ import annotations

import csv
import io
import re
from datetime import datetime

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    Form,
    Query,
    Request,
    UploadFile,
)
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
from sqlalchemy import func
from sqlalchemy.orm import Session, selectinload

from core.config import get_settings
from core.security import parse_embargo_date, validate_csrf
from core.web import redirect_with_flash, render
from database import SessionLocal, get_db
from models import ArchiveItem, IntegrityLog, Tag, User
from services.auth_service import (
    normalize_role,
    normalize_visibility,
    require_admin,
    require_archivist,
)
from services.integrity import (
    cancel_scan,
    export_integrity_csv,
    export_ledger_snapshot_csv,
    get_scan_progress,
    integrity_summary,
    run_scan_job,
    verify_single_file_now,
)
from services.storage_service import (
    apply_relocation_sync,
    create_user,
    ingest_file,
    relocation_report,
    update_user_role,
)

router = APIRouter(prefix="/admin", tags=["admin"])

LEDGER_PAGE_SIZE = 25


# ============================================================================
# Dashboard
# ============================================================================

@router.get("", response_class=HTMLResponse)
def admin_dashboard(request: Request, db: Session = Depends(get_db), _: User = Depends(require_admin)):
    """หน้าควบคุมรวม: สถิติคลัง + สรุป Integrity + Storage Relocation Tools"""
    total_items = db.query(ArchiveItem).count()
    total_size = db.query(func.coalesce(func.sum(ArchiveItem.size_bytes), 0)).scalar() or 0
    total_users = db.query(User).count()
    total_tags = db.query(Tag).count()
    summary = integrity_summary(db)

    recent_items = (
        db.query(ArchiveItem)
        .order_by(ArchiveItem.created_at.desc())
        .limit(8)
        .all()
    )
    recent_logs = (
        db.query(IntegrityLog)
        .order_by(IntegrityLog.checked_at.desc())
        .limit(8)
        .all()
    )

    from core.security import human_bytes

    return render(
        request,
        "admin/dashboard.html",
        {
            "page_title": "Admin Dashboard",
            "stats": {
                "total_items": total_items,
                "total_size": human_bytes(total_size),
                "total_users": total_users,
                "total_tags": total_tags,
                "public_items": db.query(ArchiveItem)
                .filter(ArchiveItem.visibility == "PUBLIC")
                .count(),
                "restricted_items": db.query(ArchiveItem)
                .filter(ArchiveItem.visibility == "RESTRICTED")
                .count(),
                "embargo_items": db.query(ArchiveItem)
                .filter(ArchiveItem.visibility == "EMBARGO")
                .count(),
            },
            "summary": summary,
            "recent_items": recent_items,
            "recent_logs": recent_logs,
            "scan": get_scan_progress(),
            "storage_root": get_settings().storage_root,
        },
    )


# ============================================================================
# Relocation Scanner / Sync
# ============================================================================

@router.post("/relocation/scan", response_class=HTMLResponse)
def relocation_scan(
    request: Request,
    csrf_token: str = Form(""),
    db: Session = Depends(get_db),
    _: User = Depends(require_admin),
):
    """รัน Storage Relocation Scanner — เปรียบเทียบ DB กับดิสก์"""
    if not validate_csrf(request, csrf_token):
        return redirect_with_flash("/admin", "CSRF token ไม่ถูกต้อง", "error")
    report = relocation_report(db)
    total_issue = len(report["missing"]) + len(report["moved"]) + len(report["orphans"])
    msg = (
        f"Relocation Scan เสร็จ: ไฟล์ปกติ {len(report['ok'])} รายการ, "
        f"หาย {len(report['missing'])}, ย้ายที่ {len(report['moved'])}, "
        f"orphan {len(report['orphans'])}"
    )
    if total_issue == 0:
        return redirect_with_flash("/admin", msg, "success")
    return redirect_with_flash("/admin", msg, "warning")


@router.post("/relocation/sync", response_class=HTMLResponse)
def relocation_sync(
    request: Request,
    csrf_token: str = Form(""),
    db: Session = Depends(get_db),
    actor: User = Depends(require_admin),
):
    """Sync ฐานข้อมูลให้ตรงกับตำแหน่งไฟล์จริงบนดิสก์"""
    if not validate_csrf(request, csrf_token):
        return redirect_with_flash("/admin", "CSRF token ไม่ถูกต้อง", "error")
    result = apply_relocation_sync(db, actor_id=actor.id)
    msg = (
        f"Relocation Sync เสร็จ: อัปเดต path {result['updated_paths']} รายการ, "
        f"ซ่อม orphan {result['repaired_orphans']} รายการ, "
        f"ยังหาย {result['missing']} รายการ"
    )
    return redirect_with_flash("/admin", msg, "success" if result["missing"] == 0 else "warning")


# ============================================================================
# การอัปโหลด (Ingestion)
# ============================================================================

@router.get("/upload", response_class=HTMLResponse)
def upload_page(
    request: Request,
    db: Session = Depends(get_db),
    _: User = Depends(require_archivist),
):
    """ฟอร์มนำเข้าไฟล์ พร้อมกำหนดสิทธิ์ Role/Condition/Tags"""
    users = (
        db.query(User).filter(User.is_active.is_(True)).order_by(User.username).all()
    )
    tags = db.query(Tag).order_by(Tag.name).all()
    categories = [
        r[0] for r in db.query(ArchiveItem.category).distinct().all() if r[0]
    ]
    return render(
        request,
        "admin/upload.html",
        {
            "page_title": "นำเข้าไฟล์",
            "users": users,
            "tags": tags,
            "categories": categories,
            "max_size_mb": get_settings().UPLOAD_MAX_SIZE_MB,
        },
    )


@router.post("/upload", response_class=HTMLResponse)
async def upload_submit(
    request: Request,
    file: UploadFile = ...,
    title: str = Form(""),
    description: str = Form(""),
    category: str = Form(""),
    visibility: str = Form("PUBLIC"),
    embargo_until: str = Form(""),
    tags_csv: str = Form(""),
    allowed_users: str = Form(""),
    csrf_token: str = Form(""),
    db: Session = Depends(get_db),
    actor: User = Depends(require_archivist),
):
    """รับไฟล์อัปโหลด -> คำนวณ Genesis SHA-256 -> จัดเก็บ + บันทึก metadata"""
    if not validate_csrf(request, csrf_token):
        return redirect_with_flash("/admin/upload", "CSRF token ไม่ถูกต้อง", "error")
    if file is None or not file.filename:
        return redirect_with_flash("/admin/upload", "กรุณาเลือกไฟล์ก่อนอัปโหลด", "error")

    settings = get_settings()
    if file.size and file.size > settings.upload_max_bytes:
        return redirect_with_flash(
            "/admin/upload",
            f"ไฟล์ใหญ่เกินขีดจำกัด ({settings.UPLOAD_MAX_SIZE_MB} MB)",
            "error",
        )

    vis = normalize_visibility(visibility)
    embargo_dt = parse_embargo_date(embargo_until)
    if vis == "EMBARGO" and embargo_dt is None:
        return redirect_with_flash(
            "/admin/upload", "ไฟล์แบบ EMBARGO ต้องระบุวันปลดล็อก (Embargo Until)", "error"
        )

    tag_names = [t.strip() for t in tags_csv.split(",") if t.strip()]
    allowed_ids: list[int] = []
    for chunk in re.split(r"[\s,]+", allowed_users.strip()):
        if chunk.isdigit():
            allowed_ids.append(int(chunk))

    try:
        item = ingest_file(
            db,
            file.file,
            file.filename,
            title=title,
            description=description,
            category=category,
            visibility=vis,
            embargo_until=embargo_dt,
            tag_names=tag_names,
            allowed_user_ids=allowed_ids or None,
            uploaded_by=actor.id,
        )
    except (RuntimeError, OSError) as exc:
        return redirect_with_flash("/admin/upload", f"อัปโหลดไม่สำเร็จ: {exc}", "error")

    return redirect_with_flash(
        "/admin/upload",
        f"นำเข้าไฟล์สำเร็จ: {item.original_filename} (SHA-256: {item.sha256[:16]}...)",
        "success",
    )


# ============================================================================
# การจัดการผู้ใช้ (RBAC)
# ============================================================================

@router.get("/users", response_class=HTMLResponse)
def users_page(
    request: Request,
    db: Session = Depends(get_db),
    _: User = Depends(require_admin),
):
    """หน้าจัดการสิทธิ์ผู้ใช้"""
    users = db.query(User).order_by(User.created_at.desc()).all()
    return render(
        request,
        "admin/users.html",
        {"page_title": "จัดการผู้ใช้", "users": users, "user_count": len(users)},
    )


@router.post("/users/create", response_class=HTMLResponse)
def users_create(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    email: str = Form(""),
    full_name: str = Form(""),
    role: str = Form("MEMBER"),
    csrf_token: str = Form(""),
    db: Session = Depends(get_db),
    _: User = Depends(require_admin),
):
    """สร้างผู้ใช้ใหม่"""
    if not validate_csrf(request, csrf_token):
        return redirect_with_flash("/admin/users", "CSRF token ไม่ถูกต้อง", "error")
    if len(password) < 6:
        return redirect_with_flash(
            "/admin/users", "รหัสผ่านต้องมีความยาวอย่างน้อย 6 ตัวอักษร", "error"
        )
    try:
        create_user(
            db,
            username=username,
            password=password,
            email=email,
            full_name=full_name,
            role=normalize_role(role),
        )
    except ValueError as exc:
        return redirect_with_flash("/admin/users", str(exc), "error")
    return redirect_with_flash("/admin/users", f"สร้างผู้ใช้ '{username}' สำเร็จ", "success")


@router.post("/users/{user_id}/update", response_class=HTMLResponse)
def users_update(
    request: Request,
    user_id: int,
    role: str = Form("MEMBER"),
    is_active: str = Form(""),
    csrf_token: str = Form(""),
    db: Session = Depends(get_db),
    actor: User = Depends(require_admin),
):
    """แก้ไข role / สถานะผู้ใช้ (checkbox: '1'/'on' = เปิดใช้งาน)"""
    if not validate_csrf(request, csrf_token):
        return redirect_with_flash("/admin/users", "CSRF token ไม่ถูกต้อง", "error")
    active = is_active.strip().lower() in ("1", "on", "true", "yes")
    if user_id == actor.id and not active:
        return redirect_with_flash(
            "/admin/users", "ไม่สามารถระงับบัญชีของตัวเองได้", "error"
        )
    user = update_user_role(db, user_id, normalize_role(role), active)
    if user is None:
        return redirect_with_flash("/admin/users", "ไม่พบผู้ใช้", "error")
    return redirect_with_flash(
        "/admin/users", f"อัปเดตผู้ใช้ '{user.username}' เรียบร้อย", "success"
    )


# ============================================================================
# Integrity: Ledger + Scanner
# ============================================================================

@router.get("/integrity", response_class=HTMLResponse)
def integrity_page(
    request: Request,
    status_filter: str = "",
    q: str = "",
    page: int = 1,
    db: Session = Depends(get_db),
    _: User = Depends(require_admin),
):
    """SHA-256 Ledger + ควบคุม Integrity Scanner"""
    query = db.query(ArchiveItem).options(selectinload(ArchiveItem.tags))
    if status_filter:
        query = query.filter(ArchiveItem.hash_status == status_filter.upper())
    if q.strip():
        pattern = f"%{q.strip()}%"
        query = query.filter(
            (ArchiveItem.original_filename.ilike(pattern))
            | (ArchiveItem.file_uuid.ilike(pattern))
            | (ArchiveItem.category.ilike(pattern))
        )

    page = max(page, 1)
    total = query.count()
    total_pages = max((total + LEDGER_PAGE_SIZE - 1) // LEDGER_PAGE_SIZE, 1)
    page = min(page, total_pages)
    items = (
        query.order_by(ArchiveItem.created_at.desc())
        .offset((page - 1) * LEDGER_PAGE_SIZE)
        .limit(LEDGER_PAGE_SIZE)
        .all()
    )

    return render(
        request,
        "admin/integrity.html",
        {
            "page_title": "SHA-256 Ledger & Integrity Scanner",
            "items": items,
            "total": total,
            "page": page,
            "total_pages": total_pages,
            "status_filter": status_filter,
            "q": q,
            "summary": integrity_summary(db),
            "scan": get_scan_progress(),
            "recent_logs": (
                db.query(IntegrityLog)
                .order_by(IntegrityLog.checked_at.desc())
                .limit(10)
                .all()
            ),
        },
    )


@router.post("/integrity/scan", response_class=HTMLResponse)
def integrity_scan_start(
    request: Request,
    background_tasks: BackgroundTasks,
    csrf_token: str = Form(""),
    db: Session = Depends(get_db),
    actor: User = Depends(require_admin),
):
    """
    สั่งรัน Background Integrity Scanner
    ใช้ FastAPI BackgroundTasks — ตอบ redirect กลับทันที
    และงานสแกน (Hash verification) จะรันแบบ Asynchronous หลัง response
    """
    if not validate_csrf(request, csrf_token):
        return redirect_with_flash("/admin/integrity", "CSRF token ไม่ถูกต้อง", "error")

    background_tasks.add_task(run_scan_job, SessionLocal, actor.id, "MANUAL")
    return redirect_with_flash(
        "/admin/integrity",
        f"เริ่ม Integrity Scan แล้ว — ตรวจสอบความคืบหน้าที่หน้า Ledger (รวม {db.query(ArchiveItem).count()} รายการ)",
        "success",
    )


@router.post("/integrity/cancel", response_class=HTMLResponse)
def integrity_scan_cancel(
    request: Request,
    csrf_token: str = Form(""),
    _: User = Depends(require_admin),
):
    """ยกเลิกสแกนที่กำลังรัน"""
    if not validate_csrf(request, csrf_token):
        return redirect_with_flash("/admin/integrity", "CSRF token ไม่ถูกต้อง", "error")
    if cancel_scan():
        return redirect_with_flash("/admin/integrity", "คำสั่งยกเลิกถูกส่งแล้ว", "warning")
    return redirect_with_flash("/admin/integrity", "ไม่มีสแกนกำลังรันอยู่", "info")


@router.post("/integrity/verify/{item_id}", response_class=HTMLResponse)
def integrity_verify_one(
    request: Request,
    item_id: str,
    csrf_token: str = Form(""),
    db: Session = Depends(get_db),
    actor: User = Depends(require_admin),
):
    """ตรวจสอบ SHA-256 ของไฟล์เดียวทันที"""
    if not validate_csrf(request, csrf_token):
        return redirect_with_flash("/admin/integrity", "CSRF token ไม่ถูกต้อง", "error")
    result = verify_single_file_now(db, item_id, actor.id)
    if not result["ok"]:
        return redirect_with_flash("/admin/integrity", result["message"], "error")
    status_labels = {"MATCH": "สมบูรณ์ (MATCH)", "MISMATCH": "เสียหาย (MISMATCH)", "MISSING": "ไฟล์หาย (MISSING)"}
    return redirect_with_flash(
        "/admin/integrity", f"ตรวจสอบเสร็จ: {status_labels.get(result['status'], result['status'])}", "success"
    )


# ---------------------------------------------------------------------------
# API: ความคืบหน้าแบบ Real-time (AJAX polling)
# ---------------------------------------------------------------------------

@router.get("/api/integrity/progress", response_class=JSONResponse)
def api_integrity_progress(_: User = Depends(require_admin)):
    """JSON ความคืบหน้าของ scanner — หน้าเว็บใช้ fetch ทุก 2 วินาที"""
    progress = get_scan_progress()
    return {
        "running": progress.running,
        "total": progress.total,
        "done": progress.done,
        "matched": progress.matched,
        "mismatched": progress.mismatched,
        "missing": progress.missing,
        "percent": progress.percent,
        "started_at": progress.started_at,
        "finished_at": progress.finished_at,
        "current_file": progress.current_file,
        "message": progress.message,
    }


# ============================================================================
# Export CSV (Master Audit Log)
# ============================================================================

@router.get("/integrity/export.csv", response_class=PlainTextResponse)
def integrity_export_csv(
    request: Request,
    mode: str = Query("ledger", pattern="^(ledger|snapshot)$"),
    db: Session = Depends(get_db),
    _: User = Depends(require_admin),
):
    """
    ส่งออก Master Audit Log เป็น CSV
    - mode=ledger   : ประวัติการตรวจทั้งหมด (ทุก IntegrityLog)
    - mode=snapshot : สถานะ SHA-256 ปัจจุบันของทุกไฟล์
    """
    if mode == "snapshot":
        csv_data = export_ledger_snapshot_csv(db)
        filename = f"azzr_sha256_snapshot_{datetime.utcnow():%Y%m%d_%H%M%S}.csv"
    else:
        csv_data = export_integrity_csv(db)
        filename = f"azzr_sha256_ledger_{datetime.utcnow():%Y%m%d_%H%M%S}.csv"

    from urllib.parse import quote

    headers = {
        "Content-Disposition": f"attachment; filename=\"{filename}\"; filename*=UTF-8''{quote(filename)}",
    }
    # เติม BOM (\ufeff) ให้ Excel อ่าน UTF-8 ได้ถูกต้อง
    return Response(content="\ufeff" + csv_data, media_type="text/csv; charset=utf-8", headers=headers)
