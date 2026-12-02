from fastapi import APIRouter

from app.api.apks import router as apks_router
from app.api.auth import router as auth_router
from app.api.campaigns import router as campaigns_router
from app.api.cases import router as cases_router
from app.api.dashboard import router as dashboard_router
from app.api.domains import router as domains_router

api_router = APIRouter(prefix="/api")
api_router.include_router(auth_router)
api_router.include_router(dashboard_router)
api_router.include_router(domains_router)
api_router.include_router(apks_router)
api_router.include_router(campaigns_router)
api_router.include_router(cases_router)

__all__ = ["api_router"]
