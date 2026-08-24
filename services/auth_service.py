"""
AZZR — Auth Service
หน้าที่:
1. ตรวจสอบสิทธิ์ตาม Role (RBAC): ADMIN / ARCHIVIST / MEMBER / PUBLIC
2. ตรวจสอบเงื่อนไขการเข้าถึงไฟล์ (Conditional Access Control):
   - PUBLIC   : ใครก็เปิดดูได้ (รวม Guest)
   - RESTRICTED: เฉพาะผู้ใช้ที่ถูกอนุญาต + ADMIN/ARCHIVIST
   - EMBARGO  : ปลดล็อกอัตโนมัติเมื่อถึงวันกำหนด
3. ตรวจสอบผู้ใช้ปัจจุบันจาก session (ใช้ร่วมกับทุก router)
"""
from __future__ import annotations

from typing import Any

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from core.config import get_settings
from core.security import get_session_user
from database import get_db
from models import ArchiveItem, User

ROLE_LEVELS: dict[str, int] = {
    "ADMIN": 100,
    "ARCHIVIST": 50,
    "MEMBER": 10,
    "GUEST": 0,
}

VALID_ROLES = ("ADMIN", "ARCHIVIST", "MEMBER", "GUEST")
VALID_VISIBILITIES = ("PUBLIC", "RESTRICTED", "EMBARGO")


# ---------------------------------------------------------------------------
# ผู้ใช้ปัจจุบัน (จาก session cookie)
# ---------------------------------------------------------------------------

def current_user_optional(
    request: Request, db: Session = Depends(get_db)
) -> User | None:
    """ผู้ใช้ปัจจุบันจาก session — คืน None ถ้ายังไม่ login (PUBLIC/GUEST)"""
    payload = get_session_user(request)
    if not payload:
        return None
    try:
        user_id = int(payload.get("sub", 0))
    except (TypeError, ValueError):
        return None
    user = db.query(User).filter(User.id == user_id, User.is_active.is_(True)).first()
    return user


def current_user_required(
    user: User | None = Depends(current_user_optional),
) -> User:
    """บังคับต้อง login — ถ้าไม่ได้ login จะ 401"""
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="กรุณาเข้าสู่ระบบก่อนดำเนินการ",
        )
    return user


def require_role(*roles: str):
    """Dependency factory: ตรวจสอบว่า role อยู่ในรายการที่กำหนด"""

    def _checker(user: User = Depends(current_user_required)) -> User:
        if user.role not in roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"สิทธิ์ไม่เพียงพอ — ต้องมี role: {', '.join(roles)}",
            )
        return user

    return _checker


require_admin = require_role("ADMIN")
require_archivist = require_role("ADMIN", "ARCHIVIST")
require_staff = require_role("ADMIN", "ARCHIVIST", "MEMBER")


# ---------------------------------------------------------------------------
# ตรวจสอบสิทธิ์การเข้าถึงไฟล์ (Conditional Access)
# ---------------------------------------------------------------------------

def can_view_item(user: User | None, item: ArchiveItem) -> bool:
    """
    ตรวจเงื่อนไขการเข้าถึงไฟล์:
    - ADMIN / ARCHIVIST: เข้าถึงได้ทุกไฟล์
    - MEMBER (หรือผู้ใช้ที่ login):
        * PUBLIC          -> เข้าถึงได้
        * RESTRICTED      -> เฉพาะคนที่ถูกระบุใน allowed_users
        * EMBARGO         -> ปลดล็อกแล้ว (เลยวัน) = PUBLIC; ยังไม่ถึงวัน = เหมือน RESTRICTED
    - GUEST (ไม่ login):
        * PUBLIC          -> เข้าถึงได้
        * EMBARGO ที่หมดเวลา -> เข้าถึงได้ (ปลดล็อกอัตโนมัติ)
        * RESTRICTED / EMBARGO ยังไม่ปลด -> ปฏิเสธ
    """
    if user is not None and user.role in ("ADMIN", "ARCHIVIST"):
        return True

    effective = item.effective_visibility
    if effective == "PUBLIC":
        return True
    if effective == "EMBARGO":
        # ยังไม่ถึงวันปลดล็อก — เหมือน RESTRICTED
        return user is not None and user.id in {u.id for u in item.allowed_users}
    if effective == "RESTRICTED":
        if user is None:
            return False
        return user.id in {u.id for u in item.allowed_users}
    return False


def ensure_can_view(user: User | None, item: ArchiveItem) -> None:
    """เวอร์ชัน raise HTTPException ของ can_view_item"""
    if not can_view_item(user, item):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="คุณไม่มีสิทธิ์เข้าถึงไฟล์นี้ (RESTRICTED / EMBARGO)",
        )


def visibility_label(visibility: str, embargo_until) -> str:
    """ข้อความแสดงสถานะสิทธิ์ของไฟล์ (สำหรับ UI)"""
    if visibility == "EMBARGO":
        if embargo_until is None:
            return "EMBARGO (ไม่มีวันปลดล็อก)"
        from core.security import now_utc

        if embargo_until > now_utc():
            return f"EMBARGO จนถึง {embargo_until:%Y-%m-%d %H:%M}"
        return "EMBARGO (ปลดล็อกแล้ว)"
    return visibility


def get_accessible_items(
    db: Session, user: User | None, query: Any
) -> Any:
    """
    กรอง Query ของ ArchiveItem ให้เหลือเฉพาะไฟล์ที่ผู้ใช้นั้นเข้าถึงได้
    - ADMIN/ARCHIVIST: เห็นทั้งหมด
    - ผู้ใช้ที่ login: PUBLIC + RESTRICTED/EMBARGO ที่ได้รับอนุญาต
    - Guest: PUBLIC + EMBARGO ที่ปลดล็อกแล้วเท่านั้น
    """
    if user is not None and user.role in ("ADMIN", "ARCHIVIST"):
        return query

    from sqlalchemy import or_

    if user is None:
        now = __import__("datetime").datetime.utcnow()
        return query.filter(
            or_(
                ArchiveItem.visibility == "PUBLIC",
                (ArchiveItem.visibility == "EMBARGO") & (ArchiveItem.embargo_until <= now),
            )
        )

    allowed_ids = [
        a.id for a in db.query(ArchiveItem.id).filter(
            ArchiveItem.allowed_users.any(User.id == user.id)
        ).all()
    ]
    from datetime import datetime as dt

    now = dt.utcnow()
    return query.filter(
        or_(
            ArchiveItem.visibility == "PUBLIC",
            ArchiveItem.id.in_(allowed_ids),
            (ArchiveItem.visibility == "EMBARGO") & (ArchiveItem.embargo_until <= now),
        )
    )


def user_can_manage(user: User | None) -> bool:
    """ผู้ใช้สามารถจัดการ/อัปโหลดไฟล์ได้หรือไม่ (ADMIN / ARCHIVIST)"""
    return user is not None and user.role in ("ADMIN", "ARCHIVIST")


def normalize_role(raw: str) -> str:
    """แปลงค่า role จากฟอร์มเป็นค่ามาตรฐาน"""
    role = (raw or "").strip().upper()
    return role if role in VALID_ROLES else "MEMBER"


def normalize_visibility(raw: str) -> str:
    """แปลงค่า visibility จากฟอร์มเป็นค่ามาตรฐาน"""
    vis = (raw or "").strip().upper()
    return vis if vis in VALID_VISIBILITIES else "PUBLIC"


def set_last_login(db: Session, user: User) -> None:
    """อัปเดตเวลา login ครั้งล่าสุด"""
    from datetime import datetime

    user.last_login_at = datetime.utcnow()
    db.add(user)
    db.commit()
