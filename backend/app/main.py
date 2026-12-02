"""Điểm khởi chạy FastAPI cho nền tảng Săn tận nguồn."""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.ai.provider import ai_status
from app.api import api_router
from app.core.config import get_settings


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="Săn tận nguồn – Anti-Scam Threat Intelligence API",
        version="0.1.0",
        description="Phát hiện tên miền giả mạo, phân tích tĩnh APK, suy luận hành vi xác minh bằng luật và gom chiến dịch hạ tầng.",
    )
    origins = [o.strip() for o in settings.cors_origins.split(",") if o.strip()]
    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins or ["http://localhost:3000"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.get("/api/health", tags=["system"])
    def health():
        return {"status": "ok", "env": settings.app_env, "ai": ai_status()}

    app.include_router(api_router)
    return app


app = create_app()
