"""
AZZR — Demo Script
สาธิตการทำงานครบวงจร:
1. สร้างผู้ใช้ตัวอย่าง (archivist / member1 / member2)
2. นำเข้าไฟล์ทดสอบ (PDF จำลอง, ภาพ SVG, ข้อความ) พร้อมแท็ก/สิทธิ์
3. สร้างไฟล์ RESTRICTED + EMBARGO
4. รัน Integrity Scanner ตรวจทุกไฟล์
5. Export SHA-256 Ledger (CSV)
6. จำลองการย้ายไฟล์ -> Relocation Scanner/Sync ซ่อมให้
7. ตรวจสอบ Path Traversal Guard

รัน:  python run_demo.py
"""
from __future__ import annotations

import io
import shutil
import sys
from pathlib import Path

from core.config import ensure_directories, get_settings

print("=" * 70)
print("AZZR Demo — Digital Preservation & Online Archive System")
print("=" * 70)

ensure_directories()
settings = get_settings()
print(f"\n[1] Storage Root : {settings.storage_root}")
print(f"[2] Database     : {settings.DATABASE_URL}")

# --- เตรียม database ---
from database import SessionLocal, initialize_database

initialize_database()
db = SessionLocal()

try:
    # ============================================================
    # 1. สร้างผู้ใช้ตัวอย่าง
    # ============================================================
    from services.storage_service import create_user

    print("\n[3] สร้างผู้ใช้ตัวอย่าง...")
    for uname, role in (("archivist", "ARCHIVIST"), ("member1", "MEMBER"), ("member2", "MEMBER")):
        try:
            create_user(db, username=uname, password="pass1234", full_name=uname, role=role)
            print(f"    + {uname} ({role})")
        except ValueError as exc:
            print(f"    = {uname}: {exc}")

    # ============================================================
    # 2. นำเข้าไฟล์ทดสอบ
    # ============================================================
    from datetime import datetime, timedelta, timezone

    from services.storage_service import ingest_file
    from models import User

    print("\n[4] นำเข้าไฟล์ทดสอบ...")

    # ไฟล์ 1: PDF จำลอง (ข้อความธรรมดา แต่ตั้งชื่อ .pdf)
    pdf_bytes = (
        b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
        b"2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n"
        b"3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]>>endobj\n"
        b"trailer<</Root 1 0 R>>\n%%EOF\n"
    )
    archivist = db.query(User).filter(User.username == "archivist").first()
    item1 = ingest_file(
        db, io.BytesIO(pdf_bytes), "คู่มือการใช้งานระบบ.pdf",
        title="คู่มือการใช้งานระบบ AZZR",
        description="เอกสารคู่มือการใช้งานระบบคลังเอกสารออนไลน์ ฉบับปี 2569",
        category="เอกสารราชการ",
        visibility="PUBLIC",
        tag_names=["คู่มือ", "ปี2569"],
        uploaded_by=archivist.id if archivist else None,
    )
    print(f"    + {item1.original_filename}")
    print(f"      rel_path : {item1.relative_path}")
    print(f"      sha256   : {item1.sha256}")

    # ไฟล์ 2: ภาพ SVG
    svg_bytes = (
        b'<svg xmlns="http://www.w3.org/2000/svg" width="400" height="300">'
        b'<rect width="400" height="300" fill="#1d6ef0"/>'
        b'<circle cx="200" cy="150" r="80" fill="#fff"/>'
        b'<text x="200" y="160" font-size="40" text-anchor="middle" fill="#1d6ef0">AZZR</text>'
        b'</svg>'
    )
    item2 = ingest_file(
        db, io.BytesIO(svg_bytes), "logo-azzr.svg",
        title="โลโก้ระบบ AZZR",
        description="ไฟล์เวกเตอร์โลโก้สำหรับใช้ในเอกสารราชการ",
        category="สื่อประชาสัมพันธ์",
        visibility="PUBLIC",
        tag_names=["โลโก้", "เวกเตอร์"],
        uploaded_by=archivist.id if archivist else None,
    )
    print(f"    + {item2.original_filename}  (sha256: {item2.sha256[:16]}...)")

    # ไฟล์ 3: ข้อความ
    txt_bytes = "บันทึกข้อความประชุมประจำเดือนสิงหาคม 2569\n\nวาระการประชุม...\n".encode("utf-8")
    item3 = ingest_file(
        db, io.BytesIO(txt_bytes), "บันทึกประชุม.txt",
        title="บันทึกการประชุมประจำเดือน",
        description="บันทึกข้อความการประชุมประจำเดือนสิงหาคม",
        category="เอกสารราชการ",
        visibility="PUBLIC",
        tag_names=["ประชุม"],
        uploaded_by=archivist.id if archivist else None,
    )
    print(f"    + {item3.original_filename}  (sha256: {item3.sha256[:16]}...)")

    # ไฟล์ 4: RESTRICTED — อนุญาตเฉพาะ member1
    member1 = db.query(User).filter(User.username == "member1").first()
    secret_bytes = b"STRATEGIC-PLAN-2026-TOP-SECRET\n" * 10
    item4 = ingest_file(
        db, io.BytesIO(secret_bytes), "แผนยุทธศาสตร์-ลับ.pdf",
        title="แผนยุทธศาสตร์องค์กร (ลับ)",
        description="เอกสารลับภายใน เฉพาะผู้ได้รับอนุญาต",
        category="เอกสารลับ",
        visibility="RESTRICTED",
        tag_names=["ลับ", "ยุทธศาสตร์"],
        allowed_user_ids=[member1.id] if member1 else None,
        uploaded_by=archivist.id if archivist else None,
    )
    print(f"    + {item4.original_filename}  [RESTRICTED -> {member1.username if member1 else '?'}]")

    # ไฟล์ 5: EMBARGO — ปลดล็อกใน 7 วัน
    embargo_until = datetime.now(timezone.utc) + timedelta(days=7)
    item5 = ingest_file(
        db, io.BytesIO(b"PRESS-RELEASE-NEW-PRODUCT-2026\n" * 5), "ข่าวประชาสัมพันธ์.pdf",
        title="ข่าวประชาสัมพันธ์ผลิตภัณฑ์ใหม่ (Embargo)",
        description="เผยแพร่หลังวันปลดล็อก",
        category="ข่าวประชาสัมพันธ์",
        visibility="EMBARGO",
        embargo_until=embargo_until,
        tag_names=["ข่าว", "PR"],
        uploaded_by=archivist.id if archivist else None,
    )
    print(f"    + {item5.original_filename}  [EMBARGO จนถึง {embargo_until:%Y-%m-%d %H:%M}]")

    # ============================================================
    # 3. ทดสอบ RBAC / Conditional Access
    # ============================================================
    from services.auth_service import can_view_item

    print("\n[5] ทดสอบสิทธิ์การเข้าถึง (RBAC)...")

    class FakeUser:
        def __init__(self, role, uid):
            self.role = role
            self.id = uid

    admin_fake = FakeUser("ADMIN", 1)
    member2 = db.query(User).filter(User.username == "member2").first()
    print(f"    + ADMIN  ดู RESTRICTED : {can_view_item(admin_fake, item4)}")
    print(f"    + member1 ดู RESTRICTED : {can_view_item(member1, item4)}")
    print(f"    + member2 ดู RESTRICTED : {can_view_item(member2, item4)}")
    print(f"    + Guest  ดู RESTRICTED : {can_view_item(None, item4)}")
    print(f"    + Guest  ดู PUBLIC    : {can_view_item(None, item1)}")
    print(f"    + Guest  ดู EMBARGO   : {can_view_item(None, item5)} (ยังไม่ปลด)")

    # ============================================================
    # 4. Integrity Scanner
    # ============================================================
    print("\n[6] รัน Integrity Scanner (ตรวจ SHA-256 ทั้งคลัง)...")
    from services.integrity import integrity_summary, run_scan_job

    run_scan_job(SessionLocal, actor_id=archivist.id if archivist else None, trigger="MANUAL")
    summary = integrity_summary(db)
    print(
        f"    สรุป: ทั้งหมด {summary['total']}, MATCH {summary['matched']}, "
        f"MISMATCH {summary['mismatched']}, MISSING {summary['missing']}"
    )

    # ============================================================
    # 5. Export CSV
    # ============================================================
    print("\n[7] Export SHA-256 Ledger (CSV)...")
    out_dir = Path("demo_output")
    out_dir.mkdir(exist_ok=True)
    from services.integrity import export_integrity_csv, export_ledger_snapshot_csv

    ledger_path = out_dir / "sha256_ledger.csv"
    ledger_path.write_text("\ufeff" + export_integrity_csv(db), encoding="utf-8")
    snap_path = out_dir / "sha256_snapshot.csv"
    snap_path.write_text("\ufeff" + export_ledger_snapshot_csv(db), encoding="utf-8")
    print(f"    + {ledger_path}  ({ledger_path.stat().st_size} bytes)")
    print(f"    + {snap_path}  ({snap_path.stat().st_size} bytes)")

    # ============================================================
    # 6. จำลองการย้ายไฟล์ + Relocation Sync
    # ============================================================
    print("\n[8] จำลองการย้ายไฟล์ภายใน Storage Root...")
    import os

    from core.storage import absolute_path

    src = absolute_path(item3.relative_path)
    new_rel = "2026/08/moved-folder/บันทึกประชุม.txt"
    dst = absolute_path(new_rel)
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(src), str(dst))
    print(f"    ย้าย {item3.relative_path}")
    print(f"     ->  {new_rel}")

    from services.storage_service import apply_relocation_sync, relocation_report

    report = relocation_report(db)
    print(f"    รายงาน: ปกติ {len(report['ok'])}, ย้ายที่ {len(report['moved'])}, "
          f"หาย {len(report['missing'])}, orphan {len(report['orphans'])}")
    result = apply_relocation_sync(db, actor_id=archivist.id if archivist else None)
    print(f"    Sync เสร็จ: อัปเดต path {result['updated_paths']} รายการ, "
          f"ซ่อม orphan {result['repaired_orphans']} รายการ")
    db.refresh(item3)
    print(f"    หลัง Sync relative_path = {item3.relative_path}")

    # ============================================================
    # 7. Path Traversal Guard
    # ============================================================
    print("\n[9] ทดสอบ Path Traversal Guard...")
    from core.security import is_safe_relative_path, resolve_under_root

    for evil in ("../../etc/passwd", "/etc/passwd", "D:\\windows\\system32", "..\\..\\secret.txt", "2026/../x.pdf"):
        safe = is_safe_relative_path(evil)
        resolved = resolve_under_root(settings.storage_root, evil)
        print(f"    {evil!r:35} -> safe={safe} resolved={'BLOCKED' if resolved is None else resolved}")
    print(f"    {'2026/08/x.pdf'!r:35} -> safe={is_safe_relative_path('2026/08/x.pdf')}")

    # ============================================================
    # 8. ทดสอบการย้าย Storage Root (จำลอง)
    # ============================================================
    print("\n[10] ทดสอบ Relocation Resilience (ย้าย Storage Root)...")
    backup_root = settings.storage_root
    new_root = Path("storage_moved_demo")
    if new_root.exists():
        shutil.rmtree(new_root)
    new_root.mkdir(parents=True, exist_ok=True)
    for p in settings.storage_root.rglob("*"):
        if p.is_file():
            rel = p.relative_to(settings.storage_root)
            target = new_root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, target)
    settings.STORAGE_ROOT_PATH = str(new_root.resolve())
    from services.integrity import sha256_file

    ok = all(
        sha256_file(item.relative_path) == item.sha256
        for item in db.query(__import__("models", fromlist=["ArchiveItem"]).ArchiveItem).all()
    )
    print(f"    เปลี่ยน STORAGE_ROOT_PATH -> {new_root.resolve()}")
    print(f"    ตรวจ SHA-256 ของไฟล์ทั้งหมดหลังย้าย: {'ผ่านทั้งหมด ✅' if ok else 'พบปัญหา ❌'}")
    settings.STORAGE_ROOT_PATH = str(backup_root)
    print("    (คืนค่า Storage Root เดิมแล้ว)")

    print("\n" + "=" * 70)
    print("Demo เสร็จสิ้น — ทุกฟังก์ชันทำงานปกติ")
    print(f"CSV อยู่ที่: {out_dir.resolve()}")
    print("=" * 70)

finally:
    db.close()
