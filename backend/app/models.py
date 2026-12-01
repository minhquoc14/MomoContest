"""Lược đồ PostgreSQL. Mọi thực thể chính có data_origin (LIVE/DEMO/TEST) để không lẫn dữ liệu mẫu với dữ liệu thật."""
from __future__ import annotations

import enum
from datetime import datetime, timezone

from sqlalchemy import (
    BigInteger, Boolean, DateTime, Enum, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint, func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.db import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class DataOrigin(str, enum.Enum):
    LIVE = "LIVE"
    DEMO = "DEMO"
    TEST = "TEST"


class Role(str, enum.Enum):
    admin = "admin"
    analyst = "analyst"
    viewer = "viewer"


class DomainStatus(str, enum.Enum):
    NEW = "NEW"                # mới thu thập, chưa chấm điểm
    BELOW_THRESHOLD = "BELOW_THRESHOLD"
    CANDIDATE = "CANDIDATE"    # vượt ngưỡng, chờ thu thập
    COLLECTED = "COLLECTED"
    ANALYZED = "ANALYZED"
    WHITELISTED = "WHITELISTED"


class SiteStatus(str, enum.Enum):
    UNKNOWN = "UNKNOWN"
    ACTIVE = "ACTIVE"
    UNREACHABLE = "UNREACHABLE"
    PARKED = "PARKED"
    BLOCKED = "BLOCKED"  # bị chặn bởi chính sách SSRF


class Verdict(str, enum.Enum):
    CLEAN = "CLEAN"
    SUSPICIOUS = "SUSPICIOUS"
    CONFIRMED_PHISHING = "CONFIRMED_PHISHING"
    UNKNOWN = "UNKNOWN"


class RiskLevel(str, enum.Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class JobStatus(str, enum.Enum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    DONE = "DONE"
    FAILED = "FAILED"


class CaseStatus(str, enum.Enum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    SUBMITTED = "SUBMITTED"
    RESOLVED = "RESOLVED"


class EdgeStrength(str, enum.Enum):
    STRONG = "STRONG"
    MEDIUM = "MEDIUM"
    WEAK = "WEAK"


# 1
class User(TimestampMixin, Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(80), unique=True, index=True)
    full_name: Mapped[str] = mapped_column(String(120), default="")
    password_hash: Mapped[str] = mapped_column(String(200))
    role: Mapped[Role] = mapped_column(Enum(Role, name="user_role"), default=Role.analyst)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)


# 2
class Brand(TimestampMixin, Base):
    __tablename__ = "brands"
    id: Mapped[int] = mapped_column(primary_key=True)
    slug: Mapped[str] = mapped_column(String(60), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(120))
    category: Mapped[str] = mapped_column(String(40))  # government | bank | ewallet
    keywords: Mapped[list] = mapped_column(JSONB, default=list)
    primary_color: Mapped[str | None] = mapped_column(String(20))
    reference_screenshot: Mapped[str | None] = mapped_column(String(300))
    reference_favicon_hash: Mapped[str | None] = mapped_column(String(64))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    official_domains: Mapped[list[OfficialDomain]] = relationship(back_populates="brand", cascade="all, delete-orphan")
    official_apps: Mapped[list[OfficialApp]] = relationship(back_populates="brand", cascade="all, delete-orphan")


# 3
class OfficialDomain(TimestampMixin, Base):
    __tablename__ = "official_domains"
    id: Mapped[int] = mapped_column(primary_key=True)
    brand_id: Mapped[int] = mapped_column(ForeignKey("brands.id", ondelete="CASCADE"), index=True)
    domain: Mapped[str] = mapped_column(String(253), index=True)
    verified: Mapped[bool] = mapped_column(Boolean, default=False)
    verification_source: Mapped[str | None] = mapped_column(Text)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    brand: Mapped[Brand] = relationship(back_populates="official_domains")
    __table_args__ = (UniqueConstraint("brand_id", "domain"),)


# 4
class OfficialApp(TimestampMixin, Base):
    __tablename__ = "official_apps"
    id: Mapped[int] = mapped_column(primary_key=True)
    brand_id: Mapped[int] = mapped_column(ForeignKey("brands.id", ondelete="CASCADE"), index=True)
    package_name: Mapped[str] = mapped_column(String(200), index=True)
    app_name: Mapped[str | None] = mapped_column(String(200))
    signing_cert_sha256: Mapped[str | None] = mapped_column(String(64))
    verified: Mapped[bool] = mapped_column(Boolean, default=False)
    verification_source: Mapped[str | None] = mapped_column(Text)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    brand: Mapped[Brand] = relationship(back_populates="official_apps")
    __table_args__ = (UniqueConstraint("brand_id", "package_name"),)


# 5
class Domain(TimestampMixin, Base):
    __tablename__ = "domains"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(253), unique=True, index=True)
    unicode_name: Mapped[str | None] = mapped_column(String(253))
    source: Mapped[str] = mapped_column(String(40))  # certstream | crtsh | nrd_import | pivot | manual | demo
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)  # lúc NỀN TẢNG thấy
    cert_not_before: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))  # lúc chứng chỉ có hiệu lực
    suspected_brand_id: Mapped[int | None] = mapped_column(ForeignKey("brands.id"), index=True)
    lookalike_score: Mapped[float] = mapped_column(Float, default=0.0, index=True)
    scoring: Mapped[dict] = mapped_column(JSONB, default=dict)  # matched_keywords, patterns, explanation
    risk_score: Mapped[float | None] = mapped_column(Float, index=True)
    risk_level: Mapped[RiskLevel | None] = mapped_column(Enum(RiskLevel, name="risk_level"))
    status: Mapped[DomainStatus] = mapped_column(Enum(DomainStatus, name="domain_status"), default=DomainStatus.NEW, index=True)
    site_status: Mapped[SiteStatus] = mapped_column(Enum(SiteStatus, name="site_status"), default=SiteStatus.UNKNOWN)
    verdict: Mapped[Verdict | None] = mapped_column(Enum(Verdict, name="verdict"))
    next_recheck_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    data_origin: Mapped[DataOrigin] = mapped_column(Enum(DataOrigin, name="data_origin"), default=DataOrigin.LIVE, index=True)
    suspected_brand: Mapped[Brand | None] = relationship()


# 6
class Certificate(TimestampMixin, Base):
    __tablename__ = "certificates"
    id: Mapped[int] = mapped_column(primary_key=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id", ondelete="CASCADE"), index=True)
    source: Mapped[str] = mapped_column(String(40))
    crtsh_id: Mapped[int | None] = mapped_column(BigInteger, index=True)
    issuer: Mapped[str | None] = mapped_column(Text)
    common_name: Mapped[str | None] = mapped_column(String(253))
    san_domains: Mapped[list] = mapped_column(JSONB, default=list)
    not_before: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    not_after: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


# 7
class Snapshot(TimestampMixin, Base):
    __tablename__ = "snapshots"
    id: Mapped[int] = mapped_column(primary_key=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id", ondelete="CASCADE"), index=True)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    user_agent_profile: Mapped[str] = mapped_column(String(20), default="android")
    url: Mapped[str] = mapped_column(Text)
    final_url: Mapped[str | None] = mapped_column(Text)
    http_status: Mapped[int | None] = mapped_column(Integer)
    title: Mapped[str | None] = mapped_column(Text)
    site_status: Mapped[SiteStatus] = mapped_column(Enum(SiteStatus, name="site_status"), default=SiteStatus.UNKNOWN)
    screenshot_path: Mapped[str | None] = mapped_column(String(300))
    html_path: Mapped[str | None] = mapped_column(String(300))
    html_sha256: Mapped[str | None] = mapped_column(String(64))
    html_simhash: Mapped[str | None] = mapped_column(String(32), index=True)
    favicon_hash: Mapped[str | None] = mapped_column(String(64), index=True)
    screenshot_phash: Mapped[str | None] = mapped_column(String(32))
    text_excerpt: Mapped[str | None] = mapped_column(Text)
    redirect_chain: Mapped[list] = mapped_column(JSONB, default=list)
    apk_links: Mapped[list] = mapped_column(JSONB, default=list)
    infra: Mapped[dict] = mapped_column(JSONB, default=dict)  # ip, asn, ns, rdap, cdn
    error: Mapped[str | None] = mapped_column(Text)


# 8
class WebsiteAnalysis(TimestampMixin, Base):
    __tablename__ = "website_analyses"
    id: Mapped[int] = mapped_column(primary_key=True)
    snapshot_id: Mapped[int] = mapped_column(ForeignKey("snapshots.id", ondelete="CASCADE"), index=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id", ondelete="CASCADE"), index=True)
    provider: Mapped[str] = mapped_column(String(40))
    model: Mapped[str] = mapped_column(String(80))
    raw_output: Mapped[dict] = mapped_column(JSONB, default=dict)
    validated_output: Mapped[dict] = mapped_column(JSONB, default=dict)  # sau khi loại dấu hiệu không có bằng chứng
    dropped_indicators: Mapped[list] = mapped_column(JSONB, default=list)
    visual_similarity_code: Mapped[float | None] = mapped_column(Float)  # pHash, do code tính
    risk_score: Mapped[float] = mapped_column(Float)
    risk_breakdown: Mapped[dict] = mapped_column(JSONB, default=dict)
    verdict: Mapped[Verdict] = mapped_column(Enum(Verdict, name="verdict"))
    confidence: Mapped[float | None] = mapped_column(Float)
    latency_ms: Mapped[int | None] = mapped_column(Integer)
    cost_usd: Mapped[float | None] = mapped_column(Float)
    analyzed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


# 9
class Apk(TimestampMixin, Base):
    __tablename__ = "apks"
    id: Mapped[int] = mapped_column(primary_key=True)
    sha256: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    source: Mapped[str] = mapped_column(String(40))  # upload | crawled | demo
    source_url: Mapped[str | None] = mapped_column(Text)
    first_seen_domain_id: Mapped[int | None] = mapped_column(ForeignKey("domains.id"), index=True)
    file_size: Mapped[int] = mapped_column(BigInteger)
    quarantine_path: Mapped[str] = mapped_column(String(300))
    package_name: Mapped[str | None] = mapped_column(String(200), index=True)
    app_name: Mapped[str | None] = mapped_column(String(200))
    version_name: Mapped[str | None] = mapped_column(String(80))
    signing_cert_sha256: Mapped[str | None] = mapped_column(String(64), index=True)
    impersonated_brand_id: Mapped[int | None] = mapped_column(ForeignKey("brands.id"))
    static_profile: Mapped[dict] = mapped_column(JSONB, default=dict)
    verdict: Mapped[dict] = mapped_column(JSONB, default=dict)
    severity: Mapped[RiskLevel | None] = mapped_column(Enum(RiskLevel, name="risk_level"))
    obfuscated: Mapped[bool] = mapped_column(Boolean, default=False)
    limitations: Mapped[list] = mapped_column(JSONB, default=list)
    analysis_status: Mapped[str] = mapped_column(String(20), default="PENDING")
    analyzed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    data_origin: Mapped[DataOrigin] = mapped_column(Enum(DataOrigin, name="data_origin"), default=DataOrigin.LIVE)


# 10
class ApkPermission(Base):
    __tablename__ = "apk_permissions"
    id: Mapped[int] = mapped_column(primary_key=True)
    apk_id: Mapped[int] = mapped_column(ForeignKey("apks.id", ondelete="CASCADE"), index=True)
    permission: Mapped[str] = mapped_column(String(200), index=True)
    dangerous: Mapped[bool] = mapped_column(Boolean, default=False)
    description_vi: Mapped[str | None] = mapped_column(Text)


# 11
class ApkBehavior(TimestampMixin, Base):
    __tablename__ = "apk_behaviors"
    id: Mapped[int] = mapped_column(primary_key=True)
    apk_id: Mapped[int] = mapped_column(ForeignKey("apks.id", ondelete="CASCADE"), index=True)
    behavior_key: Mapped[str] = mapped_column(String(60))
    hypothesis: Mapped[str] = mapped_column(Text)  # do LLM đề xuất
    proposed_by: Mapped[str] = mapped_column(String(40))  # llm | rule
    verification_status: Mapped[str] = mapped_column(String(20))  # VERIFIED | PARTIAL | REJECTED
    evidence: Mapped[list] = mapped_column(JSONB, default=list)
    missing_evidence: Mapped[list] = mapped_column(JSONB, default=list)
    confidence: Mapped[float] = mapped_column(Float, default=0.0)


# 12
class Indicator(TimestampMixin, Base):
    __tablename__ = "indicators"
    id: Mapped[int] = mapped_column(primary_key=True)
    type: Mapped[str] = mapped_column(String(30), index=True)  # domain | ip | url | sha256 | cert_sha256 | telegram_token | package
    value: Mapped[str] = mapped_column(Text, index=True)
    source_entity: Mapped[str] = mapped_column(String(40))  # domain:12 | apk:3
    context: Mapped[dict] = mapped_column(JSONB, default=dict)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    data_origin: Mapped[DataOrigin] = mapped_column(Enum(DataOrigin, name="data_origin"), default=DataOrigin.LIVE)
    __table_args__ = (UniqueConstraint("type", "value", "source_entity"),)


# 13
class Campaign(TimestampMixin, Base):
    __tablename__ = "campaigns"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    summary: Mapped[str | None] = mapped_column(Text)
    ai_generated_name: Mapped[bool] = mapped_column(Boolean, default=False)
    brand_id: Mapped[int | None] = mapped_column(ForeignKey("brands.id"))
    status: Mapped[str] = mapped_column(String(20), default="ACTIVE")
    first_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    stats: Mapped[dict] = mapped_column(JSONB, default=dict)
    pivot_suggestions: Mapped[list] = mapped_column(JSONB, default=list)
    data_origin: Mapped[DataOrigin] = mapped_column(Enum(DataOrigin, name="data_origin"), default=DataOrigin.LIVE)


# 14
class CampaignEntity(Base):
    __tablename__ = "campaign_entities"
    id: Mapped[int] = mapped_column(primary_key=True)
    campaign_id: Mapped[int] = mapped_column(ForeignKey("campaigns.id", ondelete="CASCADE"), index=True)
    entity_type: Mapped[str] = mapped_column(String(20))  # domain | apk | ip | c2 | cert
    entity_key: Mapped[str] = mapped_column(String(300))
    __table_args__ = (UniqueConstraint("campaign_id", "entity_type", "entity_key"),)


# 15
class GraphEdge(TimestampMixin, Base):
    __tablename__ = "graph_edges"
    id: Mapped[int] = mapped_column(primary_key=True)
    src: Mapped[str] = mapped_column(String(320), index=True)  # "domain:abc.com"
    dst: Mapped[str] = mapped_column(String(320), index=True)
    type: Mapped[str] = mapped_column(String(40))
    strength: Mapped[EdgeStrength] = mapped_column(Enum(EdgeStrength, name="edge_strength"))
    weight: Mapped[float] = mapped_column(Float)
    evidence: Mapped[dict] = mapped_column(JSONB, default=dict)
    __table_args__ = (UniqueConstraint("src", "dst", "type"),)


# 16
class Case(TimestampMixin, Base):
    __tablename__ = "cases"
    id: Mapped[int] = mapped_column(primary_key=True)
    title: Mapped[str] = mapped_column(String(300))
    status: Mapped[CaseStatus] = mapped_column(Enum(CaseStatus, name="case_status"), default=CaseStatus.PENDING, index=True)
    priority_score: Mapped[float] = mapped_column(Float, default=0.0, index=True)
    domain_id: Mapped[int | None] = mapped_column(ForeignKey("domains.id"), index=True)
    apk_id: Mapped[int | None] = mapped_column(ForeignKey("apks.id"))
    campaign_id: Mapped[int | None] = mapped_column(ForeignKey("campaigns.id"))
    assignee_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    reviewer_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    reviewer_notes: Mapped[str | None] = mapped_column(Text)
    detected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    submitted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    takedown_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    actions: Mapped[list] = mapped_column(JSONB, default=list)
    data_origin: Mapped[DataOrigin] = mapped_column(Enum(DataOrigin, name="data_origin"), default=DataOrigin.LIVE)
    domain: Mapped[Domain | None] = relationship()


# 17
class CaseEvidence(TimestampMixin, Base):
    __tablename__ = "case_evidence"
    id: Mapped[int] = mapped_column(primary_key=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(40))  # snapshot | website_analysis | apk | behavior | note
    ref_id: Mapped[int | None] = mapped_column(Integer)
    summary: Mapped[str] = mapped_column(Text)
    data: Mapped[dict] = mapped_column(JSONB, default=dict)


# 18
class Report(TimestampMixin, Base):
    __tablename__ = "reports"
    id: Mapped[int] = mapped_column(primary_key=True)
    case_id: Mapped[int | None] = mapped_column(ForeignKey("cases.id", ondelete="CASCADE"), index=True)
    campaign_id: Mapped[int | None] = mapped_column(ForeignKey("campaigns.id"))
    kind: Mapped[str] = mapped_column(String(40))  # technical | executive | tinnhiemmang | registrar | hosting | cloudflare | gsb | bank_ioc
    title: Mapped[str] = mapped_column(String(300))
    content_md: Mapped[str] = mapped_column(Text)
    generated_by: Mapped[str] = mapped_column(String(80))
    approved: Mapped[bool] = mapped_column(Boolean, default=False)
    created_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))


# 19
class ScanJob(TimestampMixin, Base):
    __tablename__ = "scan_jobs"
    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(String(30))  # live_scan | collect_domain | analyze_apk | correlate | pivot
    status: Mapped[JobStatus] = mapped_column(Enum(JobStatus, name="job_status"), default=JobStatus.QUEUED, index=True)
    params: Mapped[dict] = mapped_column(JSONB, default=dict)
    result: Mapped[dict] = mapped_column(JSONB, default=dict)
    error: Mapped[str | None] = mapped_column(Text)
    created_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    run_after: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ScanEvent(Base):
    """Sự kiện tiến trình thật do worker ghi; SSE đọc bảng này."""
    __tablename__ = "scan_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    job_id: Mapped[int] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    stage: Mapped[str] = mapped_column(String(40))
    level: Mapped[str] = mapped_column(String(10), default="info")
    message: Mapped[str] = mapped_column(Text)
    data: Mapped[dict] = mapped_column(JSONB, default=dict)


# 20
class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    action: Mapped[str] = mapped_column(String(60), index=True)
    entity_type: Mapped[str | None] = mapped_column(String(40))
    entity_id: Mapped[str | None] = mapped_column(String(80))
    detail: Mapped[dict] = mapped_column(JSONB, default=dict)
    ip: Mapped[str | None] = mapped_column(String(64))


class AppSetting(TimestampMixin, Base):
    """Trọng số chấm điểm, giới hạn quét... có thể chỉnh trên giao diện Cài đặt."""
    __tablename__ = "app_settings"
    key: Mapped[str] = mapped_column(String(80), primary_key=True)
    value: Mapped[dict] = mapped_column(JSONB, default=dict)


Index("ix_domains_brand_score", Domain.suspected_brand_id, Domain.lookalike_score.desc())
