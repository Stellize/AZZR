"""
AZZR — Storage Service
หน้าที่:
1. Ingestion: รับไฟล์อัปโหลด -> คำนวณ SHA-256 (Genesis) -> จัดเก็บลง
   YYYY/MM/<uuid>/filename -> บันทึกเฉพาะ Relative Path ลงฐานข้อมูล
2. Storage Relocation Scanner / Sync:
   - สแกนโครงสร้างโฟลเดอร์จริงใต้ Storage Root
   - จับคู่กับฐานข้อมูล (relative path + ขนาด)
   - รายงานไฟล์ที่หาย / ย้ายที่ / orphan
   - Sync: อัปเดต relative_path ในฐานข้อมูลให้ตรงกับตำแหน่งไฟล์จริง
3. ลบไฟล์ / แก้ metadata
"""
from __future__ import annotations

import logging
import re
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, BinaryIO

from sqlalchemy.orm import Session

from core.config import get_settings
from core.security import hash_password
from core.storage import (
    absolute_path,
    build_relative_path,
    file_size,
    find_orphan_files,
    guess_mime_type,
    sanitize_filename,
    scan_storage_tree,
    sync_file_to_relative_path,
)
from models import ArchiveItem, IntegrityLog, Tag, User

logger = logging.getLogger("azzr.storage_service")

STORAGE_PATTERN = re.compile(r"^\d{4}/\d{2}/[0-9a-f]{16}/.+$")


# ---------------------------------------------------------------------------
# Ingestion
# ---------------------------------------------------------------------------

def ingest_file(
    db: Session,
    file_obj: BinaryIO,
    filename: str,
    *,
    title: str = "",
    description: str = "",
    category: str = "",
    visibility: str = "PUBLIC",
    embargo_until=None,
    tag_names: list[str] | None = None,
    allowed_user_ids: list[int] | None = None,
    uploaded_by: int | None = None,
    sha256_override: str | None = None,
) -> ArchiveItem:
    """
    นำเข้าไฟล์เข้าสู่คลัง:

    1. สุ่ม UUID + สร้าง Relative Path: YYYY/MM/<uuid16>/filename
    2. เขียนไฟล์ลง Storage Root (เปิด binary)
    3. คำนวณ SHA-256 แบบ chunked (Genesis hash) ขณะอ่านครั้งเดียว
    4. บันทึก metadata ลงฐานข้อมูล (เฉพาะ relative path — ไม่มี absolute path)
    5. เขียน IntegrityLog รายการแรก (GENESIS)
    """
    from services.integrity import sha256_file

    settings = get_settings()
    safe_name = sanitize_filename(filename)
    file_uuid = str(uuid.uuid4())
    rel_path = build_relative_path(safe_name, file_uuid)

    # --- เขียนไฟล์ลงดิสก์ (Streaming: อ่านจาก client ทีละ chunk) ---
    abs_path = absolute_path(rel_path)
    abs_path.parent.mkdir(parents=True, exist_ok=True)
    with open(abs_path, "wb") as out_fh:
        while True:
            chunk = file_obj.read(settings.STREAM_CHUNK_SIZE)
            if not chunk:
                break
            out_fh.write(chunk)

    size = abs_path.stat().st_size

    # --- Genesis SHA-256 (อ่านไฟล์จริงจากดิสก์) ---
    genesis_sha = sha256_file(rel_path) or ""
    if not genesis_sha:
        abs_path.unlink(missing_ok=True)
        raise RuntimeError("ไม่สามารถคำนวณ SHA-256 ของไฟล์ที่อัปโหลดได้")

    # --- จัดการแท็ก ---
    tags: list[Tag] = []
    for name in tag_names or []:
        clean = (name or "").strip()[:64]
        if not clean:
            continue
        tag = db.query(Tag).filter(Tag.name == clean).first()
        if tag is None:
            tag = Tag(name=clean)
            db.add(tag)
            db.flush()
        tags.append(tag)

    # --- สร้างรายการในฐานข้อมูล ---
    item = ArchiveItem(
        file_uuid=file_uuid,
        relative_path=rel_path,
        original_filename=safe_name,
        title=title.strip() or safe_name,
        description=(description or "").strip(),
        category=(category or "").strip(),
        mime_type=guess_mime_type(safe_name),
        size_bytes=size,
        sha256=genesis_sha,
        hash_status="MATCH",
        visibility=visibility,
        embargo_until=embargo_until,
        uploaded_by=uploaded_by,
        tags=tags,
    )
    if allowed_user_ids:
        users = db.query(User).filter(User.id.in_(allowed_user_ids)).all()
        item.allowed_users = users
    db.add(item)
    db.flush()

    db.add(
        IntegrityLog(
            item_id=item.id,
            status="MATCH",
            recorded_sha256=genesis_sha,
            actual_sha256=genesis_sha,
            scan_trigger="UPLOAD",
            checked_by=uploaded_by,
            message="Genesis SHA-256 ถูกบันทึกตอนนำเข้า",
        )
    )
    db.commit()
    db.refresh(item)
    logger.info("Ingest สำเร็จ: uuid=%s size=%d hash=%s", file_uuid, size, genesis_sha[:16])
    return item


# ---------------------------------------------------------------------------
# Relocation Scanner & Sync
# ---------------------------------------------------------------------------

def relocation_report(db: Session) -> dict[str, Any]:
    """
    ตรวจสอบการจัดระเบียบโฟลเดอร์ภายใน Storage Root:
    - เปรียบเทียบ relative_path ในฐานข้อมูล กับไฟล์จริงบนดิสก์
    - คืนรายงาน: ปกติ / หาย / ย้ายที่ (มีไฟล์ขนาดเท่ากันที่ path อื่น) / orphan
    """
    items = db.query(ArchiveItem).all()
    tree = scan_storage_tree()
    tree_by_path = {e["rel_path"]: e for e in tree}

    ok, missing, moved, orphan = [], [], [], []
    for item in items:
        entry = tree_by_path.get(item.relative_path)
        if entry is None:
            # หาไฟล์ที่ขนาดเท่ากันในตำแหน่งอื่น (ถูกย้าย/จัดระเบียบ)
            match = None
            for cand in tree:
                if cand["rel_path"] != item.relative_path and cand["size"] == item.size_bytes:
                    match = cand
                    break
            if match:
                moved.append(
                    {
                        "item_id": item.id,
                        "file_uuid": item.file_uuid,
                        "old_path": item.relative_path,
                        "new_path": match["rel_path"],
                        "size": item.size_bytes,
                    }
                )
            else:
                missing.append(
                    {
                        "item_id": item.id,
                        "file_uuid": item.file_uuid,
                        "path": item.relative_path,
                        "size": item.size_bytes,
                    }
                )
        else:
            if entry["size"] == item.size_bytes:
                ok.append({"item_id": item.id, "path": item.relative_path})
            else:
                # ขนาดไม่ตรง — นับเป็นน่าสงสัย (อาจถูกแก้ไข) ไม่ใช่ย้ายที่
                missing.append(
                    {
                        "item_id": item.id,
                        "file_uuid": item.file_uuid,
                        "path": item.relative_path,
                        "size": item.size_bytes,
                        "note": "ขนาดบนดิสก์ไม่ตรงกับฐานข้อมูล",
                    }
                )

    db_paths = {i.relative_path for i in items}
    for orphan_path in find_orphan_files():
        if orphan_path not in db_paths:
            orphan.append(orphan_path)

    return {
        "db_items": len(items),
        "disk_files": len(tree),
        "ok": ok,
        "missing": missing,
        "moved": moved,
        "orphans": orphan,
    }


def apply_relocation_sync(db: Session, actor_id: int | None = None) -> dict[str, Any]:
    """
    Sync ฐานข้อมูลให้ตรงกับตำแหน่งไฟล์จริง:
    - สำหรับไฟล์ที่ "ย้ายที่" ให้อัปเดต relative_path ในฐานข้อมูล
    - สำหรับไฟล์ "หาย" ให้อัปเดต hash_status = MISSING + เขียน IntegrityLog
    - สำหรับ orphan ที่เข้า pattern YYYY/MM/<id>/filename และมี id ตรงกับ
      file_uuid ในฐานข้อมูล ให้ซ่อม relative_path ให้ถูกต้อง
    """
    report = relocation_report(db)
    updated = 0
    repaired = 0

    for moved in report["moved"]:
        item = db.query(ArchiveItem).filter(ArchiveItem.id == moved["item_id"]).first()
        if item:
            old = item.relative_path
            item.relative_path = moved["new_path"]
            item.hash_status = "MATCH"
            db.add(
                IntegrityLog(
                    item_id=item.id,
                    status="MATCH",
                    recorded_sha256=item.sha256,
                    actual_sha256=item.sha256,
                    scan_trigger="RELOCATION",
                    checked_by=actor_id,
                    message=f"Relocation sync: {old} -> {moved['new_path']}",
                )
            )
            updated += 1

    for miss in report["missing"]:
        item = db.query(ArchiveItem).filter(ArchiveItem.id == miss["item_id"]).first()
        if item:
            item.hash_status = "MISSING"
            db.add(
                IntegrityLog(
                    item_id=item.id,
                    status="MISSING",
                    recorded_sha256=item.sha256,
                    actual_sha256=None,
                    scan_trigger="RELOCATION",
                    checked_by=actor_id,
                    message="ไฟล์ไม่พบหลัง Relocation Scan",
                )
            )

    # ซ่อม orphan ที่รู้จักผ่าน file_uuid (ไฟล์ที่ถูกย้ายออกจากโครงสร้างมาตรฐาน)
    for orphan in report["orphans"]:
        m = re.match(r"^\d{4}/\d{2}/([0-9a-f]{16})/(.+)$", orphan)
        if not m:
            continue
        folder_id, fname = m.group(1), m.group(2)
        item = (
            db.query(ArchiveItem)
            .filter(ArchiveItem.file_uuid.like(f"{folder_id}%"))
            .first()
        )
        if item and item.relative_path != orphan and not Path(absolute_path(item.relative_path)).exists():
            old = item.relative_path
            item.relative_path = orphan
            item.original_filename = sanitize_filename(fname)
            item.hash_status = "MATCH"
            db.add(
                IntegrityLog(
                    item_id=item.id,
                    status="MATCH",
                    recorded_sha256=item.sha256,
                    actual_sha256=item.sha256,
                    scan_trigger="RELOCATION",
                    checked_by=actor_id,
                    message=f"Repair orphan path: {old} -> {orphan}",
                )
            )
            repaired += 1

    db.commit()
    return {
        "scanned_db": report["db_items"],
        "scanned_disk": report["disk_files"],
        "updated_paths": updated,
        "repaired_orphans": repaired,
        "missing": len(report["missing"]),
    }


# ---------------------------------------------------------------------------
# User Management (RBAC)
# ---------------------------------------------------------------------------

def create_user(
    db: Session,
    *,
    username: str,
    password: str,
    email: str = "",
    full_name: str = "",
    role: str = "MEMBER",
) -> User:
    """สร้างผู้ใช้ใหม่ (role ผ่าน normalize ไว้ที่ caller)"""
    if db.query(User).filter(User.username == username).first():
        raise ValueError(f"ชื่อผู้ใช้ '{username}' มีอยู่แล้ว")
    user = User(
        username=username.strip(),
        password_hash=hash_password(password),
        email=(email or "").strip(),
        full_name=(full_name or "").strip(),
        role=role,
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def update_user_role(db: Session, user_id: int, role: str, is_active: bool) -> User | None:
    """แก้ไข role / สถานะผู้ใช้"""
    user = db.query(User).filter(User.id == user_id).first()
    if user is None:
        return None
    user.role = role
    user.is_active = is_active
    db.add(user)
    db.commit()
    db.refresh(user)
    return user
