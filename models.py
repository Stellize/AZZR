"""
AZZR — SQLAlchemy ORM Models
ตารางทั้งหมด:
- users            : ผู้ใช้ระบบ (ADMIN / ARCHIVIST / MEMBER)
- roles            : ตาราง Role (อ้างอิงตามมาตรฐาน RBAC)
- archive_items    : ไฟล์ในคลัง (เก็บ RELATIVE PATH + UUID เท่านั้น)
- integrity_logs   : บันทึกผลการตรวจสอบ SHA-256 ทุกรอบ
- tags             : แท็กสำหรับจัดหมวดหมู่
- archive_item_tags: ความสัมพันธ์ many-to-many ระหว่างไฟล์กับแท็ก
- archive_item_access: อนุญาตเข้าถึงไฟล์ RESTRICTED รายบุคคล (MEMBER)
"""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Table,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from database import Base


def _uuid4_hex() -> str:
    """UUID รูปแบบ hex 32 ตัว (ไม่มีขีด) — ใช้เป็น id ของไฟล์"""
    return uuid.uuid4().hex


# ---------------------------------------------------------------------------
# ตารางกลาง (association tables)
# ---------------------------------------------------------------------------

archive_item_tags = Table(
    "archive_item_tags",
    Base.metadata,
    Column("item_id", String(32), ForeignKey("archive_items.id", ondelete="CASCADE"), primary_key=True),
    Column("tag_id", Integer, ForeignKey("tags.id", ondelete="CASCADE"), primary_key=True),
)

archive_item_access = Table(
    "archive_item_access",
    Base.metadata,
    Column("item_id", String(32), ForeignKey("archive_items.id", ondelete="CASCADE"), primary_key=True),
    Column("user_id", Integer, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True),
)


# ---------------------------------------------------------------------------
# User & Role
# ---------------------------------------------------------------------------

class Role(Base):
    """ตาราง Role — ระดับสิทธิ์ของระบบ"""

    __tablename__ = "roles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(32), unique=True, nullable=False)
    description: Mapped[str] = mapped_column(String(255), default="")

    # User.role เป็น string column (RBAC ทำงานผ่าน role name)
    # จึงต้องระบุ primaryjoin แบบชัดเจนโดยจับคู่ role name
    users: Mapped[list["User"]] = relationship(
        back_populates="role_obj",
        primaryjoin="Role.name == foreign(User.role)",
        viewonly=True,
    )


class User(Base):
    """ผู้ใช้ระบบ"""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    email: Mapped[str] = mapped_column(String(255), default="")
    full_name: Mapped[str] = mapped_column(String(255), default="")
    role: Mapped[str] = mapped_column(String(32), default="MEMBER", index=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    role_obj: Mapped["Role"] = relationship(
        back_populates="users",
        primaryjoin="Role.name == foreign(User.role)",
        viewonly=True,
    )
    integrity_logs: Mapped[list["IntegrityLog"]] = relationship(back_populates="user")
    uploads: Mapped[list["ArchiveItem"]] = relationship(back_populates="uploaded_by_user")
    allowed_items: Mapped[list["ArchiveItem"]] = relationship(
        secondary=archive_item_access, back_populates="allowed_users", lazy="selectin"
    )

    @property
    def display_name(self) -> str:
        return self.full_name or self.username


# ---------------------------------------------------------------------------
# Archive Item (ไฟล์ในคลัง)
# ---------------------------------------------------------------------------

class ArchiveItem(Base):
    """
    ไฟล์เอกสารในคลัง
    *** จุดสำคัญ: เก็บเฉพาะ relative_path (เช่น 2026/08/3f2a9c/report.pdf)
    + file_uuid — ห้ามเก็บ absolute path เด็ดขาด
    """

    __tablename__ = "archive_items"
    __table_args__ = (UniqueConstraint("relative_path", name="uq_archive_items_relative_path"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid4_hex)
    file_uuid: Mapped[str] = mapped_column(String(36), unique=True, index=True, nullable=False)
    relative_path: Mapped[str] = mapped_column(String(1024), index=True, nullable=False)
    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)

    title: Mapped[str] = mapped_column(String(255), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    category: Mapped[str] = mapped_column(String(128), default="", index=True)

    mime_type: Mapped[str] = mapped_column(String(128), default="application/octet-stream")
    size_bytes: Mapped[int] = mapped_column(Integer, default=0)
    sha256: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    hash_status: Mapped[str] = mapped_column(String(16), default="PENDING")  # PENDING/MATCH/MISMATCH/MISSING

    visibility: Mapped[str] = mapped_column(String(16), default="PUBLIC", index=True)  # PUBLIC/RESTRICTED/EMBARGO
    embargo_until: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    uploaded_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    uploaded_by_user: Mapped["User"] = relationship(back_populates="uploads")
    integrity_logs: Mapped[list["IntegrityLog"]] = relationship(
        back_populates="item", cascade="all, delete-orphan"
    )
    tags: Mapped[list["Tag"]] = relationship(
        secondary=archive_item_tags, back_populates="items", lazy="selectin"
    )
    allowed_users: Mapped[list["User"]] = relationship(
        secondary=archive_item_access, back_populates="allowed_items", lazy="selectin"
    )

    @property
    def tag_names(self) -> list[str]:
        return [t.name for t in self.tags]

    @property
    def is_embargo_active(self) -> bool:
        if self.visibility != "EMBARGO" or self.embargo_until is None:
            return False
        return self.embargo_until > datetime.utcnow()

    @property
    def effective_visibility(self) -> str:
        """visibility ที่คำนวณตามเวลา: EMBARGO ที่หมดเวลา = PUBLIC"""
        if self.visibility == "EMBARGO" and not self.is_embargo_active:
            return "PUBLIC"
        return self.visibility

    def __repr__(self) -> str:  # pragma: no cover
        return f"<ArchiveItem {self.file_uuid} {self.relative_path}>"


# ---------------------------------------------------------------------------
# Integrity Log (SHA-256 Ledger)
# ---------------------------------------------------------------------------

class IntegrityLog(Base):
    """บันทึกผลการตรวจสอบ SHA-256 แต่ละรอบ (Master Audit Log)"""

    __tablename__ = "integrity_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    item_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("archive_items.id", ondelete="CASCADE"), index=True
    )
    status: Mapped[str] = mapped_column(String(16), nullable=False, index=True)  # MATCH/MISMATCH/MISSING
    recorded_sha256: Mapped[str] = mapped_column(String(64))
    actual_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    scan_trigger: Mapped[str] = mapped_column(String(32), default="MANUAL")  # MANUAL/AUTO/UPLOAD
    checked_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    checked_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    message: Mapped[str] = mapped_column(String(255), default="")

    item: Mapped["ArchiveItem"] = relationship(back_populates="integrity_logs")
    user: Mapped["User"] = relationship(back_populates="integrity_logs")


# ---------------------------------------------------------------------------
# Tag
# ---------------------------------------------------------------------------

class Tag(Base):
    """แท็กสำหรับจัดหมวดหมู่ไฟล์"""

    __tablename__ = "tags"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    items: Mapped[list["ArchiveItem"]] = relationship(
        secondary=archive_item_tags, back_populates="tags", lazy="selectin"
    )

