"""
AZZR — Auth Router
- GET /login    : หน้าเข้าสู่ระบบ
- POST /login   : ตรวจสอบ credentials -> ตั้ง JWT session cookie
- POST /logout  : ลบ session cookie
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.orm import Session

from core.security import (
    clear_session_cookie,
    create_session_token,
    set_session_cookie,
    validate_csrf,
    verify_password,
)
from core.web import redirect_with_flash, render
from database import get_db
from models import User
from services.auth_service import set_last_login

router = APIRouter(prefix="/auth", tags=["auth"])


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request, next: str = ""):
    """แสดงหน้า Login"""
    from core.security import get_session_user

    if get_session_user(request):
        return RedirectResponse(url="/", status_code=303)
    return render(
        request,
        "login.html",
        {"next": next, "page_title": "เข้าสู่ระบบ"},
    )


@router.post("/login")
def login_submit(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    csrf_token: str = Form(""),
    db: Session = Depends(get_db),
):
    """ตรวจสอบข้อมูล login และตั้ง session cookie"""
    if not validate_csrf(request, csrf_token):
        return redirect_with_flash(
            "/auth/login", "CSRF token ไม่ถูกต้อง — ลองใหม่อีกครั้ง", "error"
        )

    user = db.query(User).filter(User.username == username.strip()).first()
    if user is None or not verify_password(password, user.password_hash):
        return redirect_with_flash(
            "/auth/login", "ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง", "error"
        )
    if not user.is_active:
        return redirect_with_flash(
            "/auth/login", "บัญชีนี้ถูกระงับการใช้งาน กรุณาติดต่อผู้ดูแลระบบ", "error"
        )

    set_last_login(db, user)
    token = create_session_token(user.id, user.role, user.username)
    response = RedirectResponse(url="/", status_code=303)
    set_session_cookie(response, token)
    from core.security import flash_message

    flash_message(response, f"ยินดีต้อนรับกลับ, {user.display_name}!", "success")
    return response


@router.post("/logout")
def logout(request: Request, csrf_token: str = Form("")):
    """
    ออกจากระบบ — ลบ session cookie
    หมายเหตุ: ต้องให้ Set-Cookie ตัวลบ (delete) เป็น HEADER สุดท้าย
    เพราะ curl 7.88 (และไคลเอนต์บางตัว) จะไม่ลบ cookie
    ถ้ามี Set-Cookie อื่นตามหลังตัวลบ
    """
    from core.security import flash_message, get_session_user

    if get_session_user(request) and not validate_csrf(request, csrf_token):
        return redirect_with_flash("/", "CSRF token ไม่ถูกต้อง", "error")
    response = RedirectResponse(url="/", status_code=303)
    flash_message(response, "ออกจากระบบเรียบร้อยแล้ว", "info")
    # ต้องอยู่ท้ายสุดเสมอ (ดูหมายเหตุด้านบน)
    clear_session_cookie(response)
    return response
