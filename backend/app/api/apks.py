"""API Tầng 5–6: danh sách APK, chi tiết hành vi, tải lên (.apk) hoặc tải an toàn từ URL qua netguard."""
from __future__ import annotations

import uuid
from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile, status
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.apk.analyzer import ApkDownloadError, _is_valid_apk_zip
from app.apk.service import download_and_analyze_apk, ingest_and_analyze_apk
from app.core.config import get_settings
from app.core.db import get_db
from app.core.netguard import BlockedDestination
from app.core.security import analyst_or_admin, audit, current_user
from app.models import Apk, ApkBehavior, ApkPermission, DataOrigin, Indicator, RiskLevel, User

router = APIRouter(prefix="/apks", tags=["apks"])


class ApkFromUrlRequest(BaseModel):
    url: str
    domain_id: int | None = None
    use_ai: bool = True
    origin: DataOrigin = DataOrigin.LIVE


def _apk_summary(a: Apk) -> dict:
    return {
        "id": a.id,
        "sha256": a.sha256,
        "source": a.source,
        "source_url": a.source_url,
        "first_seen_domain_id": a.first_seen_domain_id,
        "file_size": a.file_size,
        "package_name": a.package_name,
        "app_name": a.app_name,
        "version_name": a.version_name,
        "signing_cert_sha256": a.signing_cert_sha256,
        "impersonated_brand_id": a.impersonated_brand_id,
        "severity": a.severity.value if a.severity else None,
        "obfuscated": a.obfuscated,
        "analysis_status": a.analysis_status,
        "analyzed_at": a.analyzed_at,
        "data_origin": a.data_origin.value,
    }


def _apk_detail(db: Session, a: Apk) -> dict:
    perms = list(db.scalars(select(ApkPermission).where(ApkPermission.apk_id == a.id).order_by(ApkPermission.dangerous.desc(), ApkPermission.permission)))
    behaviors = list(db.scalars(select(ApkBehavior).where(ApkBehavior.apk_id == a.id).order_by(ApkBehavior.id)))
    indicators = list(db.scalars(select(Indicator).where(Indicator.source_entity == f"apk:{a.id}").order_by(Indicator.type)))
    return {
        **_apk_summary(a),
        "limitations": a.limitations or [],
        "static_profile": a.static_profile or {},
        "verdict": a.verdict or {},
        "permissions": [
            {"permission": p.permission, "dangerous": p.dangerous, "description_vi": p.description_vi}
            for p in perms
        ],
        "behaviors": [
            {
                "id": b.id,
                "behavior_key": b.behavior_key,
                "hypothesis": b.hypothesis,
                "proposed_by": b.proposed_by,
                "verification_status": b.verification_status,
                "evidence": b.evidence or [],
                "missing_evidence": b.missing_evidence or [],
                "confidence": b.confidence,
            }
            for b in behaviors
        ],
        "indicators": [
            {"type": i.type, "value": i.value, "context": i.context or {}} for i in indicators
        ],
    }


@router.get("")
def list_apks(
    severity: RiskLevel | None = None,
    analysis_status: str | None = None,
    origin: DataOrigin | None = None,
    q: str | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _user: User = Depends(current_user),
):
    stmt = select(Apk)
    count_stmt = select(func.count(Apk.id))
    filters = []
    if severity is not None:
        filters.append(Apk.severity == severity)
    if analysis_status:
        filters.append(Apk.analysis_status == analysis_status)
    if origin is not None:
        filters.append(Apk.data_origin == origin)
    if q:
        like = f"%{q.strip()}%"
        filters.append((Apk.package_name.ilike(like)) | (Apk.app_name.ilike(like)) | (Apk.sha256.ilike(like)))
    for f in filters:
        stmt = stmt.where(f)
        count_stmt = count_stmt.where(f)

    total = db.scalar(count_stmt) or 0
    rows = db.scalars(stmt.order_by(Apk.id.desc()).limit(limit).offset(offset))
    return {"items": [_apk_summary(a) for a in rows], "total": total, "limit": limit, "offset": offset}


@router.get("/{apk_id}")
def get_apk(
    apk_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(current_user),
):
    apk = db.get(Apk, apk_id)
    if not apk:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không tìm thấy tệp APK")
    return _apk_detail(db, apk)


@router.post("/upload", status_code=status.HTTP_201_CREATED)
async def upload_apk(
    request: Request,
    file: UploadFile = File(...),
    domain_id: int | None = Form(default=None),
    use_ai: bool = Form(default=True),
    origin: DataOrigin = Form(default=DataOrigin.LIVE),
    db: Session = Depends(get_db),
    user: User = Depends(analyst_or_admin),
):
    """Tải tệp .apk lên để cách ly và phân tích tĩnh Tầng 5–6 (không bao giờ thực thi)."""
    settings = get_settings()
    settings.quarantine_dir.mkdir(parents=True, exist_ok=True)
    tmp = settings.quarantine_dir / f"upload-{uuid.uuid4().hex}.part"
    try:
        total = 0
        with open(tmp, "wb") as f:
            while chunk := await file.read(1 << 20):
                total += len(chunk)
                if total > settings.apk_max_bytes:
                    raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, f"Tệp vượt quá {settings.apk_max_bytes} bytes")
                f.write(chunk)
        if not _is_valid_apk_zip(tmp):
            raise HTTPException(422, "Tệp không phải APK hợp lệ (thiếu ZIP/AndroidManifest.xml)")

        apk = ingest_and_analyze_apk(
            db, tmp, source="upload", source_url=file.filename, domain_id=domain_id, origin=origin, use_ai=use_ai,
        )
        ip = request.client.host if request.client else None
        audit(db, user, action="apk.upload_analyze", entity_type="apk", entity_id=apk.id,
              detail={"sha256": apk.sha256, "package": apk.package_name, "severity": apk.severity.value if apk.severity else None}, ip=ip)
        db.commit()
        return _apk_detail(db, apk)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


@router.post("/from-url", status_code=status.HTTP_201_CREATED)
def analyze_apk_from_url(
    payload: ApkFromUrlRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(analyst_or_admin),
):
    """Tải APK từ URL qua lớp chặn SSRF netguard rồi phân tích tĩnh Tầng 5–6."""
    try:
        apk = download_and_analyze_apk(
            db, payload.url, domain_id=payload.domain_id, origin=payload.origin, use_ai=payload.use_ai,
        )
    except BlockedDestination as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, f"URL bị chặn bởi chính sách SSRF: {exc}") from exc
    except ApkDownloadError as exc:
        raise HTTPException(422, str(exc)) from exc

    ip = request.client.host if request.client else None
    audit(db, user, action="apk.url_analyze", entity_type="apk", entity_id=apk.id,
          detail={"url": payload.url, "sha256": apk.sha256}, ip=ip)
    db.commit()
    return _apk_detail(db, apk)
