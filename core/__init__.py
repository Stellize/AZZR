"""
AZZR — Core Layer
ประกอบด้วย:
- config.py   : การโหลดค่าคอนฟิกจาก .env และการสร้างโฟลเดอร์เริ่มต้น
- security.py : Password hashing (bcrypt), JWT Session, CSRF, Flash, Path Traversal Guard
- storage.py  : Storage Driver (Relative Path mapping, File Streaming, Range Request)
- web.py      : Web Helpers (Jinja2 templates, render, redirect + flash)
"""
