"""
AZZR — Web Layer Helpers
- Jinja2Templates setup (พร้อม Custom Filters)
- render() ที่ส่ง context พื้นฐาน (user, csrf, flash) ให้ทุก template อัตโนมัติ
- redirect + flash แบบสั้น
"""
from __future__ import annotations

from typing import Any

from fastapi import Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from core.config import get_settings
from core.security import (
    clear_flash_cookie,
    generate_csrf_token,
    get_session_user,
    human_bytes,
    read_flash,
    set_csrf_cookies,
)

templates = Jinja2Templates(directory="templates")


def _fmt_dt(value: Any) -> str:
    """ฟอร์แมต datetime เป็น 'YYYY-MM-DD HH:MM' (เวลาท้องถิ่นของเซิร์ฟเวอร์)"""
    if value is None:
        return "-"
    if hasattr(value, "strftime"):
        return value.strftime("%Y-%m-%d %H:%M")
    return str(value)


templates.env.filters["humanbytes"] = human_bytes
templates.env.filters["datetime"] = _fmt_dt


def _preview_type(name: Any) -> str:
    from core.storage import preview_type_for

    return preview_type_for(str(name)) or "none"


templates.env.filters["previewtype"] = _preview_type


def render(
    request: Request,
    template_name: str,
    context: dict[str, Any] | None = None,
    status_code: int = 200,
) -> HTMLResponse:
    """
    Render template พร้อม context พื้นฐานอัตโนมัติ:
    - app_name, settings, current_user
    - csrf_token + ตั้ง CSRF cookies
    - flash_messages (อ่านจาก signed cookie แล้วลบ cookie ทิ้ง)
    """
    settings = get_settings()
    user = get_session_user(request)
    flash_messages = read_flash(request)
    ctx: dict[str, Any] = {
        "app_name": settings.APP_NAME,
        "app_description": settings.APP_DESCRIPTION,
        "settings": settings,
        "current_user": user,
        "csrf_token": generate_csrf_token(request),
        "flash_messages": flash_messages,
        "request": request,
    }
    if context:
        ctx.update(context)
    response = templates.TemplateResponse(
        request=request, name=template_name, context=ctx, status_code=status_code
    )
    set_csrf_cookies(response, request)
    if flash_messages:
        clear_flash_cookie(response)
    return response


def redirect_with_flash(url: str, message: str, category: str = "info") -> RedirectResponse:
    """Redirect พร้อม flash message (เซ็น cookie ปลอดภัย)"""
    from core.security import flash_message

    response = RedirectResponse(url=url, status_code=303)
    flash_message(response, message, category)
    return response
