"""Kiểm thử tích hợp FastAPI + SQLAlchemy (Auth JWT, Domains, APKs, Campaigns/Graph, Cases/Reports)."""
from __future__ import annotations

from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.db import Base, get_db
from app.core.security import hash_password
from app.main import create_app
from app.models import (
    Apk, Brand, DataOrigin, Domain, DomainStatus, OfficialDomain, RiskLevel, Role, SiteStatus, Snapshot, User,
)


@compiles(JSONB, "sqlite")
def _compile_jsonb_sqlite(_type, _compiler, **_kw):
    return "JSON"


@pytest.fixture()
def api_env():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    TestingSession = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

    # Seed tài khoản + dữ liệu nền
    with TestingSession() as db:
        analyst = User(username="analyst", full_name="Chuyên viên", password_hash=hash_password("pass1234"), role=Role.analyst)
        viewer = User(username="viewer", full_name="Giám khảo", password_hash=hash_password("view1234"), role=Role.viewer)
        brand = Brand(slug="vssid", name="VssID / BHXH", category="government", keywords=["vssid", "bhxh"])
        db.add_all([analyst, viewer, brand])
        db.flush()
        db.add(OfficialDomain(brand_id=brand.id, domain="baohiemxahoi.gov.vn", verified=True))

        d1 = Domain(
            name="vssid-capnhat.cc", source="certstream", suspected_brand_id=brand.id,
            lookalike_score=0.85, status=DomainStatus.COLLECTED, site_status=SiteStatus.ACTIVE,
            cert_not_before=datetime(2026, 9, 1, tzinfo=timezone.utc), data_origin=DataOrigin.LIVE,
        )
        d2 = Domain(
            name="bhxh-taive.xyz", source="certstream", suspected_brand_id=brand.id,
            lookalike_score=0.82, status=DomainStatus.COLLECTED, site_status=SiteStatus.ACTIVE,
            cert_not_before=datetime(2026, 9, 2, tzinfo=timezone.utc), data_origin=DataOrigin.LIVE,
        )
        db.add_all([d1, d2])
        db.flush()

        db.add_all([
            Snapshot(domain_id=d1.id, url="https://vssid-capnhat.cc", site_status=SiteStatus.ACTIVE,
                     infra={"ips": ["203.0.113.50"], "behind_cloudflare": False, "nameservers": ["ns1.evil.net"]}),
            Snapshot(domain_id=d2.id, url="https://bhxh-taive.xyz", site_status=SiteStatus.ACTIVE,
                     infra={"ips": ["203.0.113.50"], "behind_cloudflare": False, "nameservers": ["ns1.evil.net"]}),
        ])
        apk = Apk(
            sha256="a" * 64, source="crawled", first_seen_domain_id=d1.id, file_size=12345,
            quarantine_path="quarantine/aaaa.apk.quarantine", package_name="com.fake.vssid",
            app_name="VssID Giả", signing_cert_sha256="b" * 64, impersonated_brand_id=brand.id,
            static_profile={"cert_sha256s": ["b" * 64], "targeted_apps": {"com.mservice.momotransfer": "MoMo"}},
            verdict={"c2": ["c2.evil.cc"], "report": {"plain_vietnamese": "App giả danh VssID đánh cắp OTP."}},
            severity=RiskLevel.CRITICAL, analysis_status="DONE", data_origin=DataOrigin.LIVE,
        )
        db.add(apk)
        db.commit()

    app = create_app()

    def _override_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    client = TestClient(app)
    yield client
    Base.metadata.drop_all(engine)


def _auth_headers(client: TestClient, username: str, password: str) -> dict[str, str]:
    r = client.post("/api/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_health_and_auth_rbac(api_env: TestClient):
    r = api_env.get("/api/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"

    assert api_env.get("/api/auth/me").status_code == 401
    analyst_h = _auth_headers(api_env, "analyst", "pass1234")
    viewer_h = _auth_headers(api_env, "viewer", "view1234")

    assert api_env.get("/api/auth/me", headers=analyst_h).json()["role"] == "analyst"
    # viewer bị chặn thao tác ghi
    assert api_env.post("/api/campaigns/correlate", json={"use_ai": False}, headers=viewer_h).status_code == 403


def test_dashboard_domains_and_score_preview(api_env: TestClient):
    h = _auth_headers(api_env, "analyst", "pass1234")

    ov = api_env.get("/api/dashboard/overview", headers=h)
    assert ov.status_code == 200
    assert ov.json()["totals"]["domains"] == 2
    assert ov.json()["totals"]["apks"] == 1

    doms = api_env.get("/api/domains", headers=h).json()
    assert doms["total"] == 2
    d_id = doms["items"][0]["id"]
    detail = api_env.get(f"/api/domains/{d_id}", headers=h)
    assert detail.status_code == 200
    assert detail.json()["latest_snapshot"] is not None

    # Chấm điểm tức thì Tầng 2
    sc = api_env.post("/api/domains/score", json={"domain": "vssid-xacthuc.cc"}, headers=h)
    assert sc.status_code == 200
    assert sc.json()["lookalike_score"] >= 0.5
    assert sc.json()["defanged"] == "vssid-xacthuc[.]cc"

    wl = api_env.post("/api/domains/score", json={"domain": "baohiemxahoi.gov.vn"}, headers=h)
    assert wl.json()["whitelisted"] is True


def test_apk_validation_ssrf_and_detail(api_env: TestClient):
    h = _auth_headers(api_env, "analyst", "pass1234")

    # Upload file không phải APK -> 422
    bad = api_env.post("/api/apks/upload", files={"file": ("fake.apk", b"not-a-zip", "application/octet-stream")}, headers=h)
    assert bad.status_code == 422

    # URL nội bộ bị chặn SSRF -> 400
    ssrf = api_env.post("/api/apks/from-url", json={"url": "http://127.0.0.1/evil.apk", "use_ai": False}, headers=h)
    assert ssrf.status_code == 400

    apks = api_env.get("/api/apks", headers=h).json()
    assert apks["total"] == 1
    det = api_env.get(f"/api/apks/{apks['items'][0]['id']}", headers=h)
    assert det.status_code == 200
    assert det.json()["severity"] == "CRITICAL"


def test_campaign_correlation_graph_and_human_case_workflow(api_env: TestClient):
    h = _auth_headers(api_env, "analyst", "pass1234")

    # Chạy Tầng 7 gom 2 domain dùng chung IP 203.0.113.50
    corr = api_env.post("/api/campaigns/correlate", json={"origin": "LIVE", "use_ai": False}, headers=h)
    assert corr.status_code == 200
    assert corr.json()["count"] == 1
    camp_id = corr.json()["items"][0]["id"]

    camp = api_env.get(f"/api/campaigns/{camp_id}", headers=h).json()
    assert camp["stats"]["infra_backed"] is True
    assert len(camp["graph"]["edges"]) >= 2

    graph = api_env.get("/api/graph", headers=h).json()
    assert len(graph["nodes"]) >= 3

    # Tạo Case + duyệt bởi con người + sinh dự thảo báo cáo gỡ bỏ
    dom_id = api_env.get("/api/domains", headers=h).json()["items"][0]["id"]
    apk_id = api_env.get("/api/apks", headers=h).json()["items"][0]["id"]
    created = api_env.post("/api/cases", json={
        "title": "Trang giả VssID phát tán APK đánh cắp OTP",
        "domain_id": dom_id, "apk_id": apk_id, "campaign_id": camp_id, "priority_score": 0.95,
    }, headers=h)
    assert created.status_code == 201
    case_id = created.json()["id"]

    dec = api_env.post(f"/api/cases/{case_id}/decision", json={
        "status": "APPROVED", "reviewer_notes": "Đã xác minh đầy đủ bằng chứng hạ tầng và APK.",
    }, headers=h)
    assert dec.status_code == 200
    assert dec.json()["status"] == "APPROVED"

    rep = api_env.post(f"/api/cases/{case_id}/reports", json={"kind": "tinnhiemmang"}, headers=h)
    assert rep.status_code == 201
    assert rep.json()["approved"] is False
    assert "[.]" in rep.json()["content_md"]


def test_manual_domain_and_collect_analyze_endpoint(api_env: TestClient, monkeypatch):
    h = _auth_headers(api_env, "analyst", "pass1234")
    viewer_h = _auth_headers(api_env, "viewer", "view1234")

    # Tên miền chính chủ bị chặn thêm làm nghi vấn
    bad = api_env.post("/api/domains/manual", json={"domain": "baohiemxahoi.gov.vn", "origin": "TEST"}, headers=h)
    assert bad.status_code == 400

    # Thêm tên miền thủ công mới
    added = api_env.post("/api/domains/manual", json={"domain": "vssid-xacthuc-moi.cc", "origin": "TEST"}, headers=h)
    assert added.status_code == 201
    dom_id = added.json()["id"]
    assert added.json()["lookalike_score"] >= 0.5

    # Viewer không được phép chạy quét T3-4
    assert api_env.post(f"/api/domains/{dom_id}/collect-analyze", json={"profile": "android"}, headers=viewer_h).status_code == 403

    # Giả lập kết quả T3-4 để kiểm tra endpoint + audit không phụ thuộc mạng ngoài
    import sys, types
    fake_mod = types.ModuleType("app.services.domain_pipeline")

    async def _fake_collect(db, dom, *, profile="android", run_ai=True):
        dom.site_status = SiteStatus.ACTIVE
        dom.status = DomainStatus.COLLECTED
        db.flush()
        return {
            "snapshot_id": 999,
            "analysis_id": None,
            "site_status": "ACTIVE",
            "verdict": None,
            "risk_score": None,
            "apk_links_found": 0,
            "ai_note": "Đã thu thập xong Tầng 3 (stub test).",
        }

    fake_mod.collect_and_analyze_domain = _fake_collect
    monkeypatch.setitem(sys.modules, "app.services.domain_pipeline", fake_mod)

    res = api_env.post(f"/api/domains/{dom_id}/collect-analyze", json={"profile": "desktop", "run_ai": False}, headers=h)
    assert res.status_code == 200
    assert res.json()["scan"]["site_status"] == "ACTIVE"
    assert res.json()["domain"]["status"] == "COLLECTED"
