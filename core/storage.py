"""
AZZR — Storage Driver

หัวใจของระบบจัดเก็บ:
- ฐานข้อมูลเก็บเฉพาะ RELATIVE PATH (เช่น 2026/08/3f2a9c1e/report.pdf)
  ร่วมกับ UUID — ไม่เก็บ absolute path เด็ดขาด
- การย้าย Storage Root (D:\ -> E:\, หรือย้ายเซิร์ฟเวอร์) = แก้ STORAGE_ROOT_PATH
  ใน .env ค่าเดียว ระบบทำงานต่อได้ทันทีโดยไม่ต้องแก้ฐานข้อมูล
- ฟังก์ชัน Streaming + HTTP Range Request สำหรับเปิดไฟล์ขนาดใหญ่
  (วิดีโอ / เสียง / PDF หลายหน้า) ได้อย่างลื่นไหล
- ป้องกัน Path Traversal ทุกรูปแบบผ่าน resolve_under_root()
"""
from __future__ import annotations

import mimetypes
import os
import re
import shutil
import uuid
from pathlib import Path
from typing import Iterator

from core.config import get_settings
from core.security import is_safe_relative_path, resolve_under_root, safe_join

# ----------------------------- ค่าคงที่สำหรับจัดระเบียบไฟล์ -----------------------------
YEAR_RE = re.compile(r"^\d{4}$")

# นามสกุลที่อนุญาตให้แสดง Preview ในเบราว์เซอร์ได้
PREVIEWABLE_TEXT_EXTENSIONS = {
    ".txt", ".md", ".log", ".csv", ".json", ".xml", ".yaml", ".yml",
    ".html", ".htm", ".css", ".js", ".py", ".java", ".c", ".cpp", ".h",
    ".rs", ".go", ".rb", ".php", ".sh", ".sql", ".toml", ".ini", ".cfg",
    ".conf", ".ts", ".tsx", ".jsx", ".vue", ".svelte",
}
PREVIEWABLE_IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".bmp"}
PREVIEWABLE_AUDIO_EXTENSIONS = {".mp3", ".wav", ".ogg", ".oga", ".m4a", ".aac", ".opus", ".flac"}
PREVIEWABLE_VIDEO_EXTENSIONS = {".mp4", ".webm", ".ogv", ".mov", ".m4v", ".avi"}
PREVIEWABLE_PDF_EXTENSIONS = {".pdf"}


# ============================================================================
# การแมป Relative Path (จัดเก็บตามปี / เดือน / UUID)
# ============================================================================

def build_relative_path(filename: str, file_uuid: str, uploaded_at=None) -> str:
    """
    สร้าง Relative Path สำหรับจัดเก็บไฟล์ใหม่
    รูปแบบ: YYYY/MM/<uuid>/filename
    ตัวอย่าง: 2026/08/3f2a9c1e-7b4d-4f2a-9c1e-a1b2c3d4e5f6/report.pdf

    - ใช้ uuid (ไม่มีขีด) เป็นโฟลเดอร์กันชื่อซ้ำ/กันการคาดเดา path
    - sanitize ชื่อไฟล์ให้ปลอดภัยสำหรับระบบไฟล์
    """
    file_uuid = re.sub(r"[^0-9a-fA-F-]", "", file_uuid or "").lower() or uuid.uuid4().hex
    folder_id = file_uuid.replace("-", "")[:16]
    now = uploaded_at or __import__("datetime").datetime.now()
    year = f"{now.year:04d}"
    month = f"{now.month:02d}"
    safe_name = sanitize_filename(filename)
    return f"{year}/{month}/{folder_id}/{safe_name}"


def sanitize_filename(filename: str) -> str:
    """
    ทำความสะอาดชื่อไฟล์:
    - ตัด path ออกทั้งหมด (กัน upload ชื่อไฟล์ที่หลุดออกนอกโฟลเดอร์)
    - ลบอักขระต้องห้ามสำหรับระบบไฟล์
    - บังคับให้เป็น relative อย่างเดียว
    """
    if not filename:
        return "unnamed"
    name = filename.replace("\\", "/").split("/")[-1]
    name = re.sub(r'[<>:"|?*\x00-\x1f]', "_", name).strip().strip(".")
    if not name:
        name = "unnamed"
    if len(name) > 180:
        stem, ext = os.path.splitext(name)
        name = stem[: 180 - len(ext)] + ext
    return name


def file_extension(filename: str) -> str:
    """นามสกุลไฟล์แบบ lowercase (รวมจุด)"""
    return os.path.splitext(filename)[1].lower()


# ============================================================================
# ฟังก์ชันเข้าถึงไฟล์ (ผ่าน Relative Path เท่านั้น)
# ============================================================================

def absolute_path(rel_path: str) -> Path:
    """
    แปลง Relative Path -> Absolute Path ภายใต้ Storage Root
    ปลอดภัย 100%: ถ้า rel_path พยายามหลุดออกนอก root จะ raise ValueError
    """
    return safe_join(get_settings().storage_root, rel_path)


def resolve_or_none(rel_path: str) -> Path | None:
    """เวอร์ชันไม่ raise — คืน None ถ้า path ไม่ปลอดภัย"""
    return resolve_under_root(get_settings().storage_root, rel_path)


def exists(rel_path: str) -> bool:
    """ตรวจสอบว่าไฟล์มีอยู่จริงบนดิสก์หรือไม่ (ผ่าน safe path)"""
    path = resolve_or_none(rel_path)
    return bool(path and path.is_file())


def file_size(rel_path: str) -> int | None:
    """ขนาดไฟล์เป็น bytes — คืน None ถ้าไฟล์ไม่มีอยู่"""
    path = resolve_or_none(rel_path)
    if not path or not path.is_file():
        return None
    try:
        return path.stat().st_size
    except OSError:
        return None


def guess_mime_type(filename: str) -> str:
    """เดา MIME type จากนามสกุลไฟล์ (fallback: application/octet-stream)"""
    mime, _ = mimetypes.guess_type(filename)
    return mime or "application/octet-stream"


def stream_file_chunks(rel_path: str, chunk_size: int | None = None) -> Iterator[bytes]:
    """
    อ่านไฟล์แบบ Chunked Streaming (Generator)
    ใช้สำหรับยิงไฟล์ออกจาก FastAPI StreamingResponse
    """
    settings = get_settings()
    chunk_size = chunk_size or settings.STREAM_CHUNK_SIZE
    path = absolute_path(rel_path)
    if not path.is_file():
        raise FileNotFoundError(f"File not found: {rel_path}")
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            yield chunk


# ============================================================================
# HTTP Range Request Support (สำหรับวิดีโอ/เสียง/PDF หน้าโหลด)
# ============================================================================

def parse_range_header(range_header: str | None, file_length: int) -> tuple[int, int] | None:
    """
    แปลงค่า 'Range: bytes=start-end' เป็น (start, end) แบบ inclusive
    - คืน None ถ้าไม่มี range หรือ range ไม่ถูกต้อง (ให้ส่งทั้งไฟล์)
    - รองรับ suffix range 'bytes=-500' (500 bytes สุดท้าย)
    - ใช้ได้กับ range เดียวเท่านั้น (multipart ไม่รองรับ — ตอบทั้งไฟล์แทน)
    """
    if not range_header or file_length <= 0:
        return None
    if not range_header.startswith("bytes="):
        return None
    spec = range_header[len("bytes="):].strip()
    if "," in spec:
        return None  # multipart range — ส่งทั้งไฟล์ (simple)
    if "-" not in spec:
        return None
    start_str, end_str = spec.split("-", 1)
    if start_str == "":
        # suffix range: bytes=-N
        try:
            suffix_len = int(end_str)
        except ValueError:
            return None
        if suffix_len <= 0:
            return None
        start = max(file_length - suffix_len, 0)
        end = file_length - 1
        return start, end
    try:
        start = int(start_str)
    except ValueError:
        return None
    if start < 0 or start >= file_length:
        return None
    if end_str == "":
        end = file_length - 1
    else:
        try:
            end = int(end_str)
        except ValueError:
            return None
        end = min(end, file_length - 1)
    if end < start:
        return None
    return start, end


def stream_file_range(
    rel_path: str,
    start: int,
    end: int,
    chunk_size: int | None = None,
) -> Iterator[bytes]:
    """อ่านไฟล์เฉพาะช่วง [start, end] แบบ streaming (รองรับ Seek)"""
    settings = get_settings()
    chunk_size = chunk_size or settings.STREAM_CHUNK_SIZE
    path = absolute_path(rel_path)
    remaining = end - start + 1
    with open(path, "rb") as fh:
        fh.seek(start)
        while remaining > 0:
            chunk = fh.read(min(chunk_size, remaining))
            if not chunk:
                break
            remaining -= len(chunk)
            yield chunk


# ============================================================================
# ตรวจสอบความสามารถในการ Preview
# ============================================================================

def preview_type_for(filename: str) -> str | None:
    """
    ระบุประเภท Preview ที่รองรับในเบราว์เซอร์:
    pdf / image / text / audio / video / none
    """
    ext = file_extension(filename)
    if ext in PREVIEWABLE_PDF_EXTENSIONS:
        return "pdf"
    if ext in PREVIEWABLE_IMAGE_EXTENSIONS:
        return "image"
    if ext in PREVIEWABLE_AUDIO_EXTENSIONS:
        return "audio"
    if ext in PREVIEWABLE_VIDEO_EXTENSIONS:
        return "video"
    if ext in PREVIEWABLE_TEXT_EXTENSIONS:
        return "text"
    return None


# ============================================================================
# Storage Relocation Scanner / Sync
# ============================================================================

def scan_storage_tree() -> list[dict]:
    """
    สแกนโครงสร้างโฟลเดอร์ทั้งหมดภายใต้ Storage Root
    คืนรายการไฟล์จริง (relative path, ขนาด, mtime) เพื่อใช้จับคู่
    กับฐานข้อมูลตอนย้าย/จัดระเบียบโฟลเดอร์ใหม่
    """
    settings = get_settings()
    root = settings.storage_root
    results: list[dict] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for fname in sorted(filenames):
            abs_path = Path(dirpath) / fname
            try:
                stat = abs_path.stat()
            except OSError:
                continue
            rel = abs_path.relative_to(root).as_posix()
            results.append(
                {
                    "rel_path": rel,
                    "size": stat.st_size,
                    "mtime": stat.st_mtime,
                    "abs_path": str(abs_path),
                }
            )
    return results


def find_file_by_content(
    search_rel_path: str,
    expected_size: int,
    storage_tree: list[dict] | None = None,
) -> dict | None:
    """
    ค้นหาไฟล์ที่ตรงกันใน Storage Tree ด้วย (relative path, ขนาด)
    ใช้ใน Storage Relocation Scanner เพื่อจับคู่ไฟล์ที่ถูกย้ายโฟลเดอร์
    """
    tree = storage_tree if storage_tree is not None else scan_storage_tree()
    for entry in tree:
        if entry["rel_path"] == search_rel_path and entry["size"] == expected_size:
            return entry
    return None


def sync_file_to_relative_path(source_abs_path: Path, target_rel_path: str) -> None:
    """
    ย้าย/คัดลอกไฟล์จริงบนดิสก์ไปยัง relative path ใหม่ภายใต้ Storage Root
    (ใช้ตอน Sync ฐานข้อมูลกับโครงสร้างโฟลเดอร์ใหม่)
    """
    settings = get_settings()
    target = safe_join(settings.storage_root, target_rel_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    source = Path(source_abs_path).expanduser().resolve()
    if source == target:
        return
    shutil.move(str(source), str(target))


def find_orphan_files() -> list[str]:
    """
    หาไฟล์บนดิสก์ที่ไม่ได้อยู่ในรูปแบบ YYYY/MM/<id>/filename
    (เช่น ไฟล์ที่โดนวางไว้ผิดที่ หรืออดีตผู้ใช้ย้ายโฟลเดอร์แบบไม่เป็นระเบียบ)
    """
    orphans: list[str] = []
    for entry in scan_storage_tree():
        parts = entry["rel_path"].split("/")
        if len(parts) < 3:
            orphans.append(entry["rel_path"])
            continue
        if not YEAR_RE.match(parts[0]):
            orphans.append(entry["rel_path"])
    return orphans
