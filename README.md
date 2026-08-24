# AZZR — Digital Preservation & Online Archive System

ระบบคลังเอกสารและไฟล์ออนไลน์ (Digital Preservation & Online Archive System)
พัฒนาด้วย **Python 3.11+ / FastAPI (Async) / SQLAlchemy 2.0 ORM / SQLite (WAL) / Jinja2 + Tailwind CSS**

คุณสมบัติหลัก:

- 📦 **Storage Abstraction & Relocation Resilience** — ฐานข้อมูลเก็บเฉพาะ **Relative Path + UUID**
  ไม่มี Absolute Path เด็ดขาด → ย้ายไดรฟ์/เซิร์ฟเวอร์แค่แก้ `STORAGE_ROOT_PATH` ค่าเดียว
- 🔐 **SHA-256 Integrity Engine** — คำนวณ Genesis hash ตอนนำเข้า, Background Scanner แบบ Asynchronous,
  สถานะ `MATCH / MISMATCH / MISSING`, SHA-256 Ledger + Export CSV (Master Audit Log)
- 👥 **RBAC & Conditional Access** — `ADMIN / ARCHIVIST / MEMBER / GUEST` + สถานะไฟล์
  `PUBLIC / RESTRICTED / EMBARGO` (ปลดล็อกอัตโนมัติตามเวลา)
- 🖥️ **Web UI ครบ** — Public Archive (Full-text search + filter), Preview ในเบราว์เซอร์
  (PDF/Image/Text/Audio/Video), Admin Dashboard, Integrity Console, หน้า upload พร้อมกำหนดสิทธิ์
- 🛡️ **Security** — bcrypt, JWT Session Cookie (HttpOnly), CSRF double-submit,
  Path Traversal Guard (canonicalize + prefix check), Security Headers, Range Request streaming

---

## 1. ติดตั้ง (Installation)

```bash
# 1) สร้าง virtual environment (Python 3.11+)
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate

# 2) ติดตั้ง dependencies
pip install -r requirements.txt

# 3) สร้างไฟล์ .env จากตัวอย่าง
cp .env.example .env
#    แก้ SECRET_KEY ให้เป็นค่าสุ่มของคุณ (สำคัญ!)
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

## 2. รันระบบ (Run)

```bash
uvicorn main:app --host 0.0.0.0 --port 8000
# หรือ
python main.py
```

เปิดเบราว์เซอร์: <http://localhost:8000>

| หน้า | URL |
|---|---|
| Public Archive | `http://localhost:8000/` |
| Login | `http://localhost:8000/auth/login` |
| Admin Dashboard | `http://localhost:8000/admin` |
| SHA-256 Ledger | `http://localhost:8000/admin/integrity` |
| จัดการผู้ใช้ | `http://localhost:8000/admin/users` |
| นำเข้าไฟล์ | `http://localhost:8000/admin/upload` |
| API Docs | `http://localhost:8000/api/docs` |

**บัญชีผู้ดูแลระบบเริ่มต้น** (สร้างอัตโนมัติรอบแรกที่รัน) — ตั้งค่าได้ใน `.env`:

```
username: admin
password: admin123      (แก้ได้ใน .env: DEFAULT_ADMIN_PASSWORD)
```

> ⚠️ เปลี่ยนรหัสผ่าน/ตั้ง `SECRET_KEY` ก่อนใช้งานจริงเสมอ

---

## 3. โครงสร้างโปรเจกต์

```
AZZR/
├── main.py                  # FastAPI app, middleware, error handlers
├── database.py              # SQLite + WAL mode, Session engine, schema init
├── models.py                # ORM: User, Role, ArchiveItem, IntegrityLog, Tag
├── core/
│   ├── config.py            # .env config + สร้างโฟลเดอร์เริ่มต้น
│   ├── security.py          # bcrypt, JWT session, CSRF, flash, path traversal guard
│   ├── storage.py           # Storage Driver: relative path, streaming, range request
│   └── web.py               # Jinja2 render helpers + custom filters
├── services/
│   ├── integrity.py         # SHA-256 chunked, background scanner, CSV export
│   ├── auth_service.py      # RBAC + conditional access
│   └── storage_service.py   # Ingestion + relocation scanner/sync
├── routers/
│   ├── auth.py              # Login / Logout
│   ├── archive.py           # Public archive, search, preview, download
│   └── admin.py             # Dashboard, upload, RBAC, integrity, CSV export
├── templates/               # Jinja2 HTML (Tailwind CSS ผ่าน CDN)
│   ├── base.html  index.html  detail.html  login.html  404.html  403.html
│   └── admin/     dashboard.html  integrity.html  upload.html  users.html
├── static/                  # app.css, app.js
├── run_demo.py              # ตัวอย่างการใช้งานจริง (สร้างไฟล์ทดสอบ + ตรวจ integrity)
├── requirements.txt
└── .env.example
```

---

## 4. คู่มือการย้ายไดรฟ์ (Drive Migration Guide) ⭐

ระบบออกแบบมาให้ **ย้ายพื้นที่จัดเก็บได้โดยไม่ต้องแตะฐานข้อมูล**:

1. **ฐานข้อมูลเก็บ Relative Path เท่านั้น** เช่น `2026/08/3f2a9c1e.../report.pdf`
   พร้อม UUID ประจำไฟล์ — ไม่มี Absolute Path หลุดเข้า DB เด็ดขาด
2. **ขั้นตอนย้ายจาก D:\ ไป E:\** (หรือย้ายเซิร์ฟเวอร์):
   ```bash
   # 1) หยุดระบบ
   # 2) คัดลอก/ย้ายโฟลเดอร์ storage ทั้งหมด:
   #    D:\AZZR_STORAGE  ->  E:\AZZR_STORAGE
   #    (หรือ Linux: /srv/azzr/storage -> /mnt/newdisk/azzr/storage)
   # 3) แก้ไฟล์ .env เพียงค่าเดียว:
   STORAGE_ROOT_PATH=E:\AZZR_STORAGE
   # 4) รีสตาร์ทระบบ — เสร็จสิ้น ทำงานต่อได้ทันที 100%
   ```
3. **จัดระเบียบโฟลเดอร์ย่อยภายใน Storage Root ใหม่?**
   ใช้ปุ่ม **"Storage Relocation Scanner / Sync"** ที่ Admin Dashboard:
   - **Scan** — เปรียบเทียบโครงสร้างโฟลเดอร์จริงกับฐานข้อมูล
     ตรวจจับไฟล์ปกติ / หาย / ถูกย้ายที่ / วางผิดที่ (orphan)
   - **Sync** — อัปเดต Relative Path ในฐานข้อมูลให้ตรงกับตำแหน่งไฟล์จริง
     พร้อมบันทึก IntegrityLog (trigger = `RELOCATION`) เป็นหลักฐานการตรวจสอบ

---

## 5. ระบบตรวจสอบความสมบูรณ์ (Integrity & SHA-256)

- **Genesis SHA-256** ถูกคำนวณแบบ Chunked Streaming ตอนนำเข้าไฟล์
  (อ่านทีละ 1 MB ไม่โหลดทั้งไฟล์เข้า RAM) และบันทึกลง DB
- **Background Scanner** — หน้า `Admin → Integrity` กด "สั่งสแกน (Hash Verify ทั้งหมด)"
  งานรันแบบ **Asynchronous ผ่าน FastAPI BackgroundTasks** หน้าเว็บโชว์ความคืบหน้าแบบ real-time
  (polling ทุก 2 วินาที) มีปุ่มยกเลิก
- **Toggleable** — การสแกนเป็นแบบสั่งเอง/ปิดได้ ไม่รันอัตโนมัติ เพื่อประหยัด CPU/Disk I/O
  (ตรวจไฟล์เดียวได้ด้วยปุ่ม "▶ ตรวจทันที" ต่อแถว)
- **สถานะ**:
  | สถานะ | ความหมาย |
  |---|---|
  | `MATCH` | SHA-256 ตรงกับ Genesis hash — ไฟล์ปกติ |
  | `MISMATCH` | SHA-256 ไม่ตรง — ไฟล์ถูกแก้ไข/เสียหาย |
  | `MISSING` | ไฟล์ไม่อยู่บนดิสก์ (อาจถูกย้าย/ลบ) |
  | `PENDING` | ยังไม่เคยถูกตรวจ |
- **Master Audit Log** — ทุกผลการตรวจถูกบันทึกลงตาราง `integrity_logs`
  ส่งออกเป็น CSV ได้ 2 แบบ: `Ledger` (ประวัติทั้งหมด) และ `Snapshot` (สถานะปัจจุบัน 1 แถว/ไฟล์)

---

## 6. การควบคุมสิทธิ์ (RBAC & Conditional Access)

| Role | สิทธิ์ |
|---|---|
| **ADMIN** | จัดการระบบทั้งหมด, จัดการสิทธิ์ผู้ใช้, อัปโหลด, Integrity Scanner, Export CSV |
| **ARCHIVIST** | อัปโหลด, จัดหมวดหมู่, แก้ไข Metadata, ดูทุกไฟล์ |
| **MEMBER** | ดู/ดาวน์โหลดไฟล์ตามเงื่อนไขที่ได้รับอนุญาต |
| **GUEST / PUBLIC** | ดูได้เฉพาะไฟล์ `PUBLIC` (และ `EMBARGO` ที่ปลดล็อกแล้ว) |

สถานะไฟล์ (Condition Tags):

| สถานะ | พฤติกรรม |
|---|---|
| `PUBLIC` | เปิดสาธารณะ ทุกคนเข้าถึงได้ |
| `RESTRICTED` | เฉพาะผู้ใช้ที่ระบุตอนอัปโหลด + ADMIN/ARCHIVIST |
| `EMBARGO` | ล็อกจนถึงวัน/เวลาที่กำหนด — **ปลดล็อกอัตโนมัติ** เมื่อถึงเวลา |
| (Embargo หมดเวลา) | กลายเป็น `PUBLIC` ให้อัตโนมัติทันที |

---

## 7. ความปลอดภัย (Security)

- **Password**: bcrypt (ผ่าน Passlib) — ไม่เก็บรหัสผ่าน plaintext
- **Session**: JWT HS256 ใน HttpOnly cookie, หมดอายุอัตโนมัติ, secure flag ตั้งได้ใน `.env`
- **CSRF**: double-submit cookie + HMAC signature ทุกฟอร์ม
- **Path Traversal (LFI) Guard**: ทุกการอ่านไฟล์ผ่าน `resolve_under_root()`
  → canonicalize ด้วย `.resolve()` + ตรวจ prefix ว่าอยู่ใต้ Storage Root จริง
- **File Streaming**: Chunked + **HTTP Range Request** (`206 Partial Content`)
  เปิดวิดีโอ/เสียง/PDF หน้าหลังได้ลื่นไหล รองรับ seek
- **Security Headers**: `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, CSP
- **Flash Message**: เซ็น HMAC — ผู้ใช้ปลอมแปลงไม่ได้

---

## 8. การตั้งค่า (Configuration)

ดูรายละเอียดทั้งหมดใน [`.env.example`](.env.example)

| ตัวแปร | ค่าเริ่มต้น | คำอธิบาย |
|---|---|---|
| `STORAGE_ROOT_PATH` | `./storage` | ตำแหน่งพื้นที่จัดเก็บไฟล์ (แก้ค่าเดียวเมื่อย้ายไดรฟ์) |
| `DATABASE_URL` | `sqlite:///./azzr.db` | เปลี่ยนเป็น PostgreSQL ได้: `postgresql+psycopg2://...` |
| `SECRET_KEY` | — | คีย์เซ็น JWT/CSRF/Flash (สุ่มใหม่: `secrets.token_urlsafe(48)`) |
| `UPLOAD_MAX_SIZE_MB` | `2048` | ขีดจำกัดขนาดไฟล์อัปโหลด |
| `HASH_CHUNK_SIZE` | `1048576` | chunk ขนาด 1 MB สำหรับ SHA-256 |
| `STREAM_CHUNK_SIZE` | `262144` | chunk ขนาด 256 KB สำหรับส่งไฟล์ |
| `DEFAULT_ADMIN_*` | admin/admin123 | บัญชีผู้ดูแลระบบเริ่มต้น (สร้างรอบแรก) |

## 9. ตัวอย่างการใช้งาน (Demo Script)

```bash
# สร้างไฟล์ทดสอบ + ผู้ใช้ทดสอบ + รัน integrity scan + export CSV
python run_demo.py
```

สคริปต์จะ:
1. สร้างบัญชี `archivist` / `member1` / `member2`
2. นำเข้าไฟล์ตัวอย่าง 3 ไฟล์ (PDF จำลอง, ภาพ SVG, ข้อความ) พร้อมแท็กและสิทธิ์ต่างกัน
3. สร้างไฟล์ลับ RESTRICTED ระบุผู้ใช้ที่เข้าถึงได้
4. เรียก Integrity Scanner ตรวจทุกไฟล์
5. Export SHA-256 Ledger เป็น CSV ที่ `./demo_output/`
6. จำลอง "ย้ายไฟล์" แล้วให้ Relocation Scanner/Sync ซ่อมให้

---

## 10. API Endpoints (สรุป)

| Method | Path | คำอธิบาย |
|---|---|---|
| GET | `/` | Public Archive (search/filter/pagination) |
| GET | `/item/{id}` | รายละเอียดไฟล์ + preview |
| GET | `/preview/{id}` | สตรีม preview (Range supported) |
| GET | `/download/{id}` | ดาวน์โหลด (Range supported) |
| GET | `/thumbnail/{id}` | ภาพตัวอย่าง |
| GET/POST | `/auth/login` | หน้า/ตรวจสอบ login |
| POST | `/auth/logout` | ออกจากระบบ |
| GET | `/admin` | Dashboard |
| GET/POST | `/admin/upload` | ฟอร์ม/นำเข้าไฟล์ |
| GET | `/admin/users` | จัดการผู้ใช้ |
| POST | `/admin/users/create` | สร้างผู้ใช้ |
| POST | `/admin/users/{id}/update` | แก้ role/สถานะ |
| GET | `/admin/integrity` | SHA-256 Ledger + scanner |
| POST | `/admin/integrity/scan` | เริ่มสแกน (BackgroundTasks) |
| POST | `/admin/integrity/cancel` | ยกเลิกสแกน |
| POST | `/admin/integrity/verify/{id}` | ตรวจไฟล์เดียว |
| GET | `/admin/api/integrity/progress` | ความคืบหน้า (JSON) |
| GET | `/admin/integrity/export.csv?mode=ledger\|snapshot` | Export CSV |
| POST | `/admin/relocation/scan` | Storage Relocation Scan |
| POST | `/admin/relocation/sync` | Sync ฐานข้อมูลกับดิสก์ |
| GET | `/health` | Health check |

---

## 11. การขยายไป PostgreSQL

1. ติดตั้งไดรเวอร์: `pip install psycopg2-binary`
2. แก้ `.env`:
   ```
   DATABASE_URL=postgresql+psycopg2://azzr:password@localhost:5432/azzr
   ```
3. รันระบบ — ตารางถูกสร้างอัตโนมัติ (SQLAlchemy Metadata)

> หมายเหตุ: ระบบใช้ SQLite `datetime.utcnow()` เป็นค่าเริ่มต้นของคอลัมน์เวลาทั้งหมด
> ซึ่งเข้ากันได้กับ PostgreSQL เช่นกัน
