"""
AZZR — Integrity Service
หน้าที่:
1. คำนวณ SHA-256 แบบ Streaming (Chunked) — ไม่โหลดทั้งไฟล์เข้า RAM
2. Background Integrity Scanner — ตรวจสอบไฟล์ทั้งหมดแบบ Async (BackgroundTasks)
3. สรุปผล + เขียน IntegrityLog (SHA-256 Ledger) ทุกรอบการตรวจ
4. CSV Exporter — ส่งออก Master Audit Log เป็น CSV มาตรฐาน

สถานะของไฟล์:
- PENDING   : ยังไม่เคยถูกตรวจ (เพิ่งอัปโหลด)
- MATCH     : SHA-256 ตรงกับค่าที่บันทึกไว้ (Genesis hash)
- MISMATCH  : ไฟล์ถูกแก้ไข/เสียหาย (hash ไม่ตรง)
- MISSING   : ไฟล์ไม่อยู่บนดิสก์
"""
from __future__ import annotations

import csv
import hashlib
import io
import logging
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Iterator

from fastapi import BackgroundTasks, Request
from sqlalchemy.orm import Session

from core.config import get_settings
from core.storage import absolute_path, file_size
from models import ArchiveItem, IntegrityLog

logger = logging.getLogger("azzr.integrity")

# ---------------------------------------------------------------------------
# สถานะการทำงานของ Background Scanner (process เดียว, thread-safe)
# ---------------------------------------------------------------------------

SCAN_STATE = {
    "running": False,
    "cancel_requested": False,
    "total": 0,
    "done": 0,
    "matched": 0,
    "mismatched": 0,
    "missing": 0,
    "started_at": None,
    "finished_at": None,
    "current_file": "",
    "message": "idle",
}
_state_lock = threading.Lock()


@dataclass
class ScanProgress:
    """ข้อมูลความคืบหน้าของ scanner (สำหรับแสดงผลแบบ real-time ผ่าน API)"""

    running: bool
    total: int
    done: int
    matched: int
    mismatched: int
    missing: int
    percent: float
    started_at: str | None
    finished_at: str | None
    current_file: str
    message: str


# ---------------------------------------------------------------------------
# SHA-256 (Chunked / Streaming)
# ---------------------------------------------------------------------------

def sha256_file(rel_path: str, chunk_size: int | None = None) -> str | None:
    """
    คำนวณ SHA-256 ของไฟล์จริงแบบ Streaming (อ่านทีละ chunk)
    คืน hex digest หรือ None ถ้าไฟล์ไม่มีอยู่/อ่านไม่ได้
    """
    settings = get_settings()
    chunk_size = chunk_size or settings.HASH_CHUNK_SIZE
    path = absolute_path(rel_path)
    if not path.is_file():
        return None
    hasher = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            while True:
                chunk = fh.read(chunk_size)
                if not chunk:
                    break
                hasher.update(chunk)
    except OSError as exc:
        logger.error("อ่านไฟล์ %s ไม่สำเร็จ: %s", rel_path, exc)
        return None
    return hasher.hexdigest()


# ---------------------------------------------------------------------------
# Background Integrity Scanner
# ---------------------------------------------------------------------------

def _scan_single_item(db: Session, item: ArchiveItem, trigger: str, actor_id: int | None) -> str:
    """ตรวจสอบ hash ของไฟล์เดียว — คืนสถานะ MATCH/MISMATCH/MISSING"""
    recorded = item.sha256
    if not item.relative_path:
        return "MISSING"

    actual = sha256_file(item.relative_path)
    if actual is None:
        status = "MISSING"
        message = "ไฟล์ไม่พบใน Storage Root"
    elif actual == recorded.lower():
        status = "MATCH"
        message = "SHA-256 ตรงกับ Genesis hash"
    else:
        status = "MISMATCH"
        message = "SHA-256 ไม่ตรง — ไฟล์อาจถูกแก้ไขหรือเสียหาย"

    item.hash_status = status
    db.add(
        IntegrityLog(
            item_id=item.id,
            status=status,
            recorded_sha256=recorded.lower(),
            actual_sha256=actual,
            scan_trigger=trigger,
            checked_by=actor_id,
            message=message,
        )
    )
    return status


def run_scan_job(db_session_factory, actor_id: int | None = None, trigger: str = "MANUAL") -> None:
    """
    งาน Background Integrity Scan (ทำงานใน thread แยก)
    - วนตรวจทุกไฟล์ในฐานข้อมูล เทียบ hash กับดิสก์
    - เขียนผลลง IntegrityLog ทุกรายการ
    - อัปเดต SCAN_STATE เพื่อให้ UI โชว์ความคืบหน้าแบบ real-time
    """
    with _state_lock:
        if SCAN_STATE["running"]:
            logger.info("Scanner กำลังทำงานอยู่แล้ว — ข้ามคำสั่งใหม่")
            return
        SCAN_STATE.update(
            running=True,
            cancel_requested=False,
            total=0,
            done=0,
            matched=0,
            mismatched=0,
            missing=0,
            started_at=datetime.utcnow().isoformat(),
            finished_at=None,
            current_file="",
            message="กำลังเริ่มสแกน...",
        )

    try:
        db: Session = db_session_factory()
        try:
            items = db.query(ArchiveItem).order_by(ArchiveItem.created_at).all()
            SCAN_STATE["total"] = len(items)
            SCAN_STATE["message"] = f"พบไฟล์ {len(items)} รายการ เริ่มตรวจ..."
            logger.info("เริ่ม Integrity Scan: %d รายการ", len(items))

            for item in items:
                with _state_lock:
                    if SCAN_STATE["cancel_requested"]:
                        SCAN_STATE["message"] = "สแกนถูกยกเลิกโดยผู้ดูแลระบบ"
                        break
                SCAN_STATE["current_file"] = item.original_filename
                status = _scan_single_item(db, item, trigger, actor_id)
                with _state_lock:
                    SCAN_STATE["done"] += 1
                    if status == "MATCH":
                        SCAN_STATE["matched"] += 1
                    elif status == "MISMATCH":
                        SCAN_STATE["mismatched"] += 1
                    else:
                        SCAN_STATE["missing"] += 1
                db.commit()
        finally:
            db.close()
    except Exception as exc:  # noqa: BLE001
        logger.exception("Integrity Scan เกิดข้อผิดพลาด: %s", exc)
        with _state_lock:
            SCAN_STATE["message"] = f"เกิดข้อผิดพลาด: {exc}"
    finally:
        with _state_lock:
            SCAN_STATE["running"] = False
            SCAN_STATE["finished_at"] = datetime.utcnow().isoformat()
            SCAN_STATE["current_file"] = ""
            if not SCAN_STATE["cancel_requested"]:
                SCAN_STATE["message"] = "สแกนเสร็จสิ้น"
            logger.info(
                "Integrity Scan เสร็จ: MATCH=%d MISMATCH=%d MISSING=%d",
                SCAN_STATE["matched"],
                SCAN_STATE["mismatched"],
                SCAN_STATE["missing"],
            )


def start_background_scan(
    background_tasks: BackgroundTasks,
    request: Request,
    db_session_factory,
    actor_id: int | None,
    trigger: str = "MANUAL",
) -> None:
    """สั่งรัน scanner แบบ BackgroundTasks (ไม่บล็อก request)"""
    # FastAPI BackgroundTasks รันใน thread pool ของ process เดียวกัน
    background_tasks.add_task(
        run_scan_job, db_session_factory, actor_id, trigger
    )


def cancel_scan() -> bool:
    """สั่งยกเลิกสแกนที่กำลังรัน — คืน True ถ้ามีสแกนกำลังรันอยู่"""
    with _state_lock:
        if not SCAN_STATE["running"]:
            return False
        SCAN_STATE["cancel_requested"] = True
        return True


def get_scan_progress() -> ScanProgress:
    """อ่านสถานะปัจจุบันของ scanner (thread-safe snapshot)"""
    with _state_lock:
        total = SCAN_STATE["total"]
        done = SCAN_STATE["done"]
        percent = (done / total * 100.0) if total else 0.0
        return ScanProgress(
            running=SCAN_STATE["running"],
            total=total,
            done=done,
            matched=SCAN_STATE["matched"],
            mismatched=SCAN_STATE["mismatched"],
            missing=SCAN_STATE["missing"],
            percent=round(percent, 1),
            started_at=SCAN_STATE["started_at"],
            finished_at=SCAN_STATE["finished_at"],
            current_file=SCAN_STATE["current_file"],
            message=SCAN_STATE["message"],
        )


# ---------------------------------------------------------------------------
# สรุปผลความสมบูรณ์ของคลังทั้งหมด
# ---------------------------------------------------------------------------

def integrity_summary(db: Session) -> dict[str, Any]:
    """สรุปสถานะ hash ของไฟล์ทั้งหมดในคลัง (จาก column hash_status ล่าสุด)"""
    total = db.query(ArchiveItem).count()
    counts: dict[str, int] = {"MATCH": 0, "MISMATCH": 0, "MISSING": 0, "PENDING": 0}
    for status, cnt in (
        db.query(ArchiveItem.hash_status, __import__("sqlalchemy").func.count())
        .group_by(ArchiveItem.hash_status)
        .all()
    ):
        counts[status or "PENDING"] = cnt
    ok_percent = (counts["MATCH"] / total * 100.0) if total else 100.0
    return {
        "total": total,
        "matched": counts.get("MATCH", 0),
        "mismatched": counts.get("MISMATCH", 0),
        "missing": counts.get("MISSING", 0),
        "pending": counts.get("PENDING", 0),
        "ok_percent": round(ok_percent, 1),
    }


# ---------------------------------------------------------------------------
# CSV Exporter (Master Audit Log)
# ---------------------------------------------------------------------------

def export_integrity_csv(db: Session) -> str:
    """
    ส่งออก SHA-256 Ledger (ประวัติการตรวจทั้งหมด) เป็น CSV
    มาตรฐาน RFC 4180 — เปิดได้ด้วย Excel / LibreOffice / Google Sheets
    """
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "log_id",
            "checked_at",
            "status",
            "file_uuid",
            "relative_path",
            "original_filename",
            "size_bytes",
            "mime_type",
            "category",
            "visibility",
            "recorded_sha256",
            "actual_sha256",
            "scan_trigger",
            "checked_by",
            "message",
        ]
    )
    rows = (
        db.query(IntegrityLog)
        .order_by(IntegrityLog.checked_at.desc(), IntegrityLog.id.desc())
        .all()
    )
    for log in rows:
        item = log.item
        writer.writerow(
            [
                log.id,
                log.checked_at.strftime("%Y-%m-%d %H:%M:%S") if log.checked_at else "",
                log.status,
                item.file_uuid if item else "",
                item.relative_path if item else "",
                item.original_filename if item else "",
                item.size_bytes if item else "",
                item.mime_type if item else "",
                item.category if item else "",
                item.visibility if item else "",
                log.recorded_sha256,
                log.actual_sha256 or "",
                log.scan_trigger,
                log.checked_by or "",
                log.message,
            ]
        )
    return output.getvalue()


def export_ledger_snapshot_csv(db: Session) -> str:
    """
    ส่งออกสถานะ SHA-256 ปัจจุบันของไฟล์ทั้งหมด (1 แถวต่อ 1 ไฟล์)
    ใช้เป็น Master Audit Log ฉบับย่อ/แจกจ่าย
    """
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "file_uuid",
            "relative_path",
            "original_filename",
            "title",
            "category",
            "size_bytes",
            "mime_type",
            "visibility",
            "embargo_until",
            "sha256",
            "hash_status",
            "created_at",
        ]
    )
    items = db.query(ArchiveItem).order_by(ArchiveItem.created_at.desc()).all()
    for item in items:
        writer.writerow(
            [
                item.file_uuid,
                item.relative_path,
                item.original_filename,
                item.title,
                item.category,
                item.size_bytes,
                item.mime_type,
                item.visibility,
                item.embargo_until.strftime("%Y-%m-%d %H:%M:%S") if item.embargo_until else "",
                item.sha256,
                item.hash_status,
                item.created_at.strftime("%Y-%m-%d %H:%M:%S") if item.created_at else "",
            ]
        )
    return output.getvalue()


def verify_single_file_now(db: Session, item_id: str, actor_id: int | None) -> dict[str, Any]:
    """ตรวจสอบ hash ของไฟล์เดียวทันที (กดปุ่ม Verify ใน UI)"""
    item = db.query(ArchiveItem).filter(ArchiveItem.id == item_id).first()
    if item is None:
        return {"ok": False, "message": "ไม่พบไฟล์"}
    status = _scan_single_item(db, item, "MANUAL", actor_id)
    db.commit()
    return {"ok": True, "status": status, "sha256": item.sha256}
