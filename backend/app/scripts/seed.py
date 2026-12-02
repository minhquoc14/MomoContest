"""Khởi tạo dữ liệu nền: thương hiệu, tên miền/app chính thức, trọng số, tài khoản.

Chạy: python -m app.scripts.seed
Mật khẩu lấy từ biến môi trường ADMIN_PASSWORD / DEMO_PASSWORD; nếu thiếu sẽ sinh ngẫu nhiên và in ra MỘT lần.
"""
import os
import secrets
from datetime import datetime, timezone

from sqlalchemy import select

from app.core.db import Base, engine, session_scope
from app.core.security import hash_password
from app.models import AppSetting, Brand, OfficialApp, OfficialDomain, Role, User
from app.services.brand_seed import BRANDS, PLAY_VERIFIED_ON
from app.services.scoring import DEFAULT_WEIGHTS

DEFAULT_RISK_WEIGHTS = {"lookalike": 0.25, "visual": 0.20, "vlm": 0.45, "apk": 0.10}
DEFAULT_SCAN_LIMITS = {"max_candidates": 10, "lookback_days": 30, "lookalike_threshold": 0.5, "scans_per_user_per_hour": 6}


def seed() -> None:
    if str(engine.url).startswith("sqlite"):
        Base.metadata.create_all(engine)
    verified_at = datetime.fromisoformat(PLAY_VERIFIED_ON).replace(tzinfo=timezone.utc)
    with session_scope() as db:
        for b in BRANDS:
            brand = db.scalar(select(Brand).where(Brand.slug == b["slug"]))
            if not brand:
                brand = Brand(slug=b["slug"])
                db.add(brand)
            brand.name, brand.category, brand.keywords, brand.primary_color = b["name"], b["category"], b["keywords"], b["color"]
            db.flush()
            have_d = {d.domain for d in brand.official_domains}
            for d in b["domains"]:
                if d not in have_d:
                    brand.official_domains.append(OfficialDomain(
                        domain=d, verified=d.endswith(".gov.vn"),
                        verification_source="Hậu tố .gov.vn do Bộ TT&TT quản lý" if d.endswith(".gov.vn") else "Cấu hình của đội – cần xác minh thêm",
                        verified_at=verified_at if d.endswith(".gov.vn") else None))
            have_a = {a.package_name for a in brand.official_apps}
            for pkg, name in b["apps"]:
                if pkg not in have_a:
                    brand.official_apps.append(OfficialApp(
                        package_name=pkg, app_name=name, verified=True,
                        verification_source=f"https://play.google.com/store/apps/details?id={pkg} (HTTP 200, tên app & nhà phát triển khớp)",
                        verified_at=verified_at))

        for key, val in {"lookalike_weights": DEFAULT_WEIGHTS, "risk_weights": DEFAULT_RISK_WEIGHTS,
                         "scan_limits": DEFAULT_SCAN_LIMITS}.items():
            if not db.get(AppSetting, key):
                db.add(AppSetting(key=key, value=val))

        created = []
        for username, full, role, env in [("admin", "Quản trị viên", Role.admin, "ADMIN_PASSWORD"),
                                          (os.getenv("DEMO_USERNAME", "giamkhao"), "Giám khảo (dùng thử)", Role.analyst, "DEMO_PASSWORD")]:
            if db.scalar(select(User).where(User.username == username)):
                continue
            pw = os.getenv(env) or secrets.token_urlsafe(10)
            db.add(User(username=username, full_name=full, role=role, password_hash=hash_password(pw)))
            created.append((username, pw if not os.getenv(env) else "(từ biến môi trường)"))
    for u, p in created:
        print(f"Đã tạo tài khoản {u}: {p}")
    print("Seed xong.")


if __name__ == "__main__":
    seed()
