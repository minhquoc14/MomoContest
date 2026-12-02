"""Điều phối Tầng 5 + 6 và lưu kết quả vào PostgreSQL (apks, apk_permissions, apk_behaviors, indicators)."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import delete, select
from sqlalchemy.orm import Session, selectinload

from app.ai.provider import AIProvider
from app.apk.analyzer import (
    DANGEROUS_PERMISSIONS, analyze_apk, download_apk, quarantine_apk,
)
from app.apk.behavior import analyze_behavior
from app.core.config import get_settings
from app.models import (
    Apk, ApkBehavior, ApkPermission, Brand, DataOrigin, Indicator, RiskLevel,
)
from app.services.brand_seed import EXTRA_FINANCIAL_PACKAGES


def load_brand_catalog(db: Session) -> tuple[list[dict], dict[str, str]]:
    """Đọc danh mục thương hiệu & OfficialApp từ DB, ghép thêm EXTRA_FINANCIAL_PACKAGES."""
    brands_catalog: list[dict] = []
    target_packages: dict[str, str] = dict(EXTRA_FINANCIAL_PACKAGES)
    q = select(Brand).options(selectinload(Brand.official_apps))
    for b in db.scalars(q):
        if not b.enabled:
            continue
        apps = []
        for oa in b.official_apps:
            apps.append({
                "package_name": oa.package_name,
                "app_name": oa.app_name,
                "signing_cert_sha256": oa.signing_cert_sha256,
            })
            target_packages[oa.package_name] = oa.app_name or b.name
        brands_catalog.append({
            "id": b.id,
            "slug": b.slug,
            "name": b.name,
            "keywords": list(b.keywords or []),
            "apps": apps,
        })
    return brands_catalog, target_packages


def _rel_quarantine_path(path: Path) -> str:
    base = get_settings().data_dir.resolve()
    try:
        return str(path.resolve().relative_to(base)).replace("\\", "/")
    except ValueError:
        return str(path)


def _upsert_indicator(
    db: Session,
    *,
    ind_type: str,
    value: str,
    source_entity: str,
    context: dict,
    origin: DataOrigin,
) -> None:
    if not value:
        return
    existing = db.scalar(
        select(Indicator).where(
            Indicator.type == ind_type,
            Indicator.value == value,
            Indicator.source_entity == source_entity,
        )
    )
    if existing is None:
        db.add(Indicator(
            type=ind_type,
            value=value,
            source_entity=source_entity,
            context=context,
            data_origin=origin,
        ))
    else:
        existing.context = context


def ingest_and_analyze_apk(
    db: Session,
    file_path: str | Path,
    *,
    source: str = "upload",
    source_url: str | None = None,
    domain_id: int | None = None,
    origin: DataOrigin = DataOrigin.LIVE,
    use_ai: bool = True,
    provider: AIProvider | None = None,
) -> Apk:
    """Cách ly APK, chạy Tầng 5 + 6 và lưu đầy đủ vào DB (idempotent theo sha256)."""
    sha, qpath = quarantine_apk(file_path)
    brands_catalog, target_packages = load_brand_catalog(db)

    apk = db.scalar(select(Apk).where(Apk.sha256 == sha))
    if apk is None:
        apk = Apk(
            sha256=sha,
            source=source,
            source_url=source_url,
            first_seen_domain_id=domain_id,
            file_size=qpath.stat().st_size,
            quarantine_path=_rel_quarantine_path(qpath),
            analysis_status="RUNNING",
            data_origin=origin,
        )
        db.add(apk)
        db.flush()
    else:
        if domain_id and apk.first_seen_domain_id is None:
            apk.first_seen_domain_id = domain_id
        if source_url and not apk.source_url:
            apk.source_url = source_url
        apk.analysis_status = "RUNNING"

    try:
        profile = analyze_apk(
            qpath,
            sha=sha,
            brands=brands_catalog if brands_catalog else None,
            target_packages=target_packages if brands_catalog else None,
        )
        verdict = analyze_behavior(profile, provider=provider, use_ai=use_ai)
    except Exception as exc:
        apk.analysis_status = "FAILED"
        apk.limitations = [f"lỗi phân tích: {type(exc).__name__}: {exc}"]
        db.flush()
        raise

    oc = profile.get("official_check") or {}
    impersonated_brand_id = (
        oc.get("brand_id")
        if str(oc.get("status", "")).startswith("IMPERSONATION")
        else None
    )

    apk.file_size = profile["file_size"]
    apk.package_name = profile.get("package_name")
    apk.app_name = profile.get("app_name")
    apk.version_name = profile.get("version_name")
    apk.signing_cert_sha256 = profile.get("signing_cert_sha256")
    apk.impersonated_brand_id = impersonated_brand_id
    apk.static_profile = profile
    apk.verdict = verdict
    apk.severity = RiskLevel(verdict["severity"])
    apk.obfuscated = bool(profile.get("obfuscated"))
    apk.limitations = list(profile.get("limitations") or [])
    apk.analysis_status = "DONE"
    apk.analyzed_at = datetime.now(timezone.utc)
    db.flush()

    # Ghi đè quyền & hành vi cho bản phân tích mới nhất
    db.execute(delete(ApkPermission).where(ApkPermission.apk_id == apk.id))
    dangerous_map = profile.get("dangerous_permissions") or {}
    all_perms = sorted(set(profile.get("permissions") or []) | set(dangerous_map.keys()))
    for perm in all_perms:
        is_dang = perm in dangerous_map or perm in DANGEROUS_PERMISSIONS
        db.add(ApkPermission(
            apk_id=apk.id,
            permission=perm,
            dangerous=is_dang,
            description_vi=dangerous_map.get(perm) or DANGEROUS_PERMISSIONS.get(perm),
        ))

    db.execute(delete(ApkBehavior).where(ApkBehavior.apk_id == apk.id))
    for b in verdict.get("behaviors") or []:
        db.add(ApkBehavior(
            apk_id=apk.id,
            behavior_key=b["behavior_key"],
            hypothesis=b["hypothesis"],
            proposed_by=b["proposed_by"],
            verification_status=b["verification_status"],
            evidence=b.get("evidence") or [],
            missing_evidence=b.get("missing_evidence") or [],
            confidence=float(b.get("confidence") or 0.0),
        ))

    # Trích xuất & lưu IOC vào bảng indicators
    src_entity = f"apk:{apk.id}"
    base_ctx = {"package_name": apk.package_name, "severity": verdict["severity"]}
    _upsert_indicator(db, ind_type="sha256", value=apk.sha256, source_entity=src_entity, context=base_ctx, origin=origin)
    if apk.package_name:
        _upsert_indicator(db, ind_type="package", value=apk.package_name, source_entity=src_entity, context=base_ctx, origin=origin)
    for cert in profile.get("cert_sha256s") or []:
        _upsert_indicator(db, ind_type="cert_sha256", value=cert, source_entity=src_entity, context=base_ctx, origin=origin)
    for tok in profile.get("telegram_tokens") or []:
        _upsert_indicator(db, ind_type="telegram_token", value=tok, source_entity=src_entity, context=base_ctx, origin=origin)
    for ip in (profile.get("ips") or [])[:15]:
        _upsert_indicator(db, ind_type="ip", value=ip, source_entity=src_entity, context=base_ctx, origin=origin)
    for url in (profile.get("urls") or [])[:25]:
        _upsert_indicator(db, ind_type="url", value=url, source_entity=src_entity, context=base_ctx, origin=origin)

    db.flush()
    return apk


def download_and_analyze_apk(
    db: Session,
    url: str,
    *,
    domain_id: int | None = None,
    origin: DataOrigin = DataOrigin.LIVE,
    use_ai: bool = True,
    provider: AIProvider | None = None,
) -> Apk:
    """Tải APK từ URL qua netguard (chống SSRF), cách ly rồi phân tích Tầng 5 + 6."""
    _sha, qpath = download_apk(url)
    return ingest_and_analyze_apk(
        db,
        qpath,
        source="crawled",
        source_url=url,
        domain_id=domain_id,
        origin=origin,
        use_ai=use_ai,
        provider=provider,
    )
