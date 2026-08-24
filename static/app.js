/* ============================================================
   AZZR — Custom JavaScript (Vanilla JS)
   ============================================================ */

(function () {
    'use strict';

    /* ---------- Flash message: ปิดอัตโนมัติหลัง 6 วินาที ---------- */
    document.addEventListener('DOMContentLoaded', function () {
        var flashes = document.querySelectorAll('.flash-message');
        flashes.forEach(function (el) {
            setTimeout(function () {
                el.classList.add('auto-hide');
                setTimeout(function () { el.remove(); }, 700);
            }, 6000);
        });
    });

    /* ---------- Auto-dismiss alert เมื่อกดปุ่มปิด ---------- */
    document.addEventListener('click', function (e) {
        var closeBtn = e.target.closest('[data-dismiss]');
        if (closeBtn) {
            var target = closeBtn.getAttribute('data-dismiss');
            var el = document.getElementById(target) || closeBtn.closest('.flash-message');
            if (el) el.remove();
        }
    });

    /* ---------- ยืนยันก่อนลบ/สั่งการสำคัญ (ใช้กับ data-confirm) ---------- */
    document.addEventListener('submit', function (e) {
        var form = e.target;
        var confirmMsg = form.getAttribute('data-confirm');
        if (confirmMsg && !window.confirm(confirmMsg)) {
            e.preventDefault();
            e.stopPropagation();
        }
    });

    /* ---------- ป้องกันส่งฟอร์มซ้ำ (double submit) ---------- */
    document.addEventListener('submit', function (e) {
        var form = e.target;
        if (form.getAttribute('data-no-duplicate') !== null) return;
        var btn = form.querySelector('button[type="submit"]');
        if (btn && btn.disabled) {
            e.preventDefault();
            return;
        }
        if (btn) {
            btn.disabled = true;
            var original = btn.textContent;
            btn.textContent = '⏳ กำลังดำเนินการ...';
            setTimeout(function () {
                btn.disabled = false;
                btn.textContent = original;
            }, 8000);
        }
    }, true);
})();
