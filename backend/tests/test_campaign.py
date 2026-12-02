"""Kiểm thử Tầng 7 – Đồ thị hạ tầng và gom chiến dịch."""
from __future__ import annotations

from datetime import datetime, timezone

from app.ai.provider import AIMeta, AIProvider, Part
from app.models import EdgeStrength
from app.services.campaign import ApkInput, DomainInput, build_infra_graph, cluster_campaigns


class FakeNamingAI(AIProvider):
    name = "fake"

    def __init__(self, fail: bool = False):
        self.fail = fail
        self.calls = 0

    def complete_json(self, system: str, parts: list[Part], max_tokens: int = 2000, model: str | None = None):
        self.calls += 1
        if self.fail:
            raise RuntimeError("simulated error")
        return {
            "name": "Chiến dịch giả VssID phát tán APK",
            "summary": "Nhóm tên miền dùng chung IP máy chủ và cùng tệp APK giả VssID.",
            "pivots": ["vssid", "baohiem"],
        }, AIMeta(provider="fake", model="fake-1", latency_ms=4)


def _dt(y: int, m: int, d: int = 1) -> datetime:
    return datetime(y, m, d, tzinfo=timezone.utc)


def test_shared_ip_and_apk_cluster_is_infra_backed():
    domains = [
        DomainInput(
            domain="vssid-capnhat.cc", brand_id=1, brand_slug="vssid", brand_name="VssID",
            lookalike_score=0.85, site_status="ACTIVE", first_seen=_dt(2026, 8, 1),
            infra={"ips": ["203.0.113.10"], "behind_cloudflare": False, "nameservers": ["ns1.evilhost.net"]},
        ),
        DomainInput(
            domain="bhxh-online.xyz", brand_id=1, brand_slug="vssid", brand_name="VssID",
            lookalike_score=0.8, site_status="ACTIVE", first_seen=_dt(2026, 8, 3),
            infra={"ips": ["203.0.113.10"], "behind_cloudflare": False, "nameservers": ["ns1.evilhost.net"]},
        ),
    ]
    apks = [
        ApkInput(sha256="f" * 64, domain="vssid-capnhat.cc", cert_sha256s=["c" * 64],
                 c2_hosts=["c2.evil.cc"], targeted_apps={"com.mservice.momotransfer": "MoMo"}),
        ApkInput(sha256="f" * 64, domain="bhxh-online.xyz", cert_sha256s=["c" * 64],
                 c2_hosts=["c2.evil.cc"], targeted_apps={"com.mservice.momotransfer": "MoMo"}),
    ]
    clusters, g = cluster_campaigns(domains, apks, use_ai=False)
    assert len(clusters) == 1
    cl = clusters[0]
    assert cl.infra_backed is True
    assert cl.domains == ["bhxh-online.xyz", "vssid-capnhat.cc"]
    assert "apk" in cl.shared_feature_kinds
    assert "ip" in cl.shared_feature_kinds
    assert "MoMo" in cl.targeted_apps
    # Cạnh APK có độ mạnh STRONG
    apk_edge = g["domain:vssid-capnhat.cc"][f"apk:{'f' * 64}"]
    assert apk_edge["strength"] == EdgeStrength.STRONG


def test_cloudflare_parked_and_clean_do_not_merge():
    domains = [
        # Cùng IP Cloudflare -> KHÔNG được nối
        DomainInput(
            domain="momo-hotro1.com", brand_id=2, brand_slug="momo", brand_name="MoMo",
            lookalike_score=0.75, site_status="ACTIVE",
            infra={"ips": ["104.21.1.2"], "behind_cloudflare": True, "nameservers": ["ada.ns.cloudflare.com"]},
        ),
        DomainInput(
            domain="vcb-verify.net", brand_id=3, brand_slug="vietcombank", brand_name="Vietcombank",
            lookalike_score=0.75, site_status="ACTIVE",
            infra={"ips": ["104.21.1.2"], "behind_cloudflare": True, "nameservers": ["ada.ns.cloudflare.com"]},
        ),
        # Trang đỗ/rao bán cùng IP -> KHÔNG được nối
        DomainInput(
            domain="evn-pay.xyz", brand_id=4, brand_slug="evn", brand_name="EVN",
            lookalike_score=0.7, site_status="PARKED",
            infra={"ips": ["198.51.100.5"], "behind_cloudflare": False, "nameservers": ["ns1.sedoparking.com"]},
        ),
        DomainInput(
            domain="bidv-hotro.xyz", brand_id=5, brand_slug="bidv", brand_name="BIDV",
            lookalike_score=0.7, site_status="PARKED",
            infra={"ips": ["198.51.100.5"], "behind_cloudflare": False, "nameservers": ["ns1.sedoparking.com"]},
        ),
        # Trang CLEAN -> bị loại khỏi đồ thị
        DomainInput(
            domain="momo-news.vn", brand_id=2, brand_slug="momo", brand_name="MoMo",
            lookalike_score=0.7, verdict="CLEAN", site_status="ACTIVE",
            infra={"ips": ["203.0.113.99"], "behind_cloudflare": False},
        ),
    ]
    clusters, g = cluster_campaigns(domains, use_ai=False)
    assert clusters == []
    assert "domain:momo-news.vn" not in g


def test_template_only_cluster_marked_not_infra_backed():
    domains = [
        DomainInput(domain="vssid1.cc", brand_id=1, brand_slug="vssid", brand_name="VssID",
                    lookalike_score=0.8, cert_not_before=_dt(2026, 9, 2)),
        DomainInput(domain="vssid2.cc", brand_id=1, brand_slug="vssid", brand_name="VssID",
                    lookalike_score=0.8, cert_not_before=_dt(2026, 9, 5)),
    ]
    clusters, _ = cluster_campaigns(domains, use_ai=False)
    assert len(clusters) == 1
    assert clusters[0].infra_backed is False
    assert "chưa có bằng chứng hạ tầng chung" in clusters[0].summary


def test_simhash_links_cloned_phishing_pages():
    # Hai chuỗi simhash 64-bit chỉ lệch nhau 2 bit (<= 6) -> phải nối thành cùng chiến dịch
    domains = [
        DomainInput(domain="alpha-gov.cc", lookalike_score=0.8, site_status="ACTIVE", html_simhash="0f0f0f0f0f0f0f0f"),
        DomainInput(domain="beta-gov.xyz", lookalike_score=0.8, site_status="ACTIVE", html_simhash="0f0f0f0f0f0f0f0c"),
        # Trang khác hẳn (lệch > 30 bit) -> không nối
        DomainInput(domain="other-gov.xyz", lookalike_score=0.8, site_status="ACTIVE", html_simhash="f0f0f0f0f0f0f0f0"),
    ]
    clusters, _ = cluster_campaigns(domains, use_ai=False)
    assert len(clusters) == 1
    assert clusters[0].infra_backed is True
    assert clusters[0].domains == ["alpha-gov.cc", "beta-gov.xyz"]
    assert "simhash" in clusters[0].shared_feature_kinds


def test_hub_pruning_removes_mega_feature():
    domains = [
        DomainInput(
            domain=f"site{i}.cc", lookalike_score=0.8, site_status="ACTIVE",
            infra={"ips": ["203.0.113.77"], "behind_cloudflare": False},
        )
        for i in range(6)
    ]
    g = build_infra_graph(domains, hub_max=4)
    assert "ip:203.0.113.77" not in g


def test_ai_naming_and_fallback():
    domains = [
        DomainInput(domain="vssid-a.cc", brand_id=1, brand_slug="vssid", brand_name="VssID",
                    lookalike_score=0.8, site_status="ACTIVE", infra={"ips": ["203.0.113.20"]}),
        DomainInput(domain="vssid-b.cc", brand_id=1, brand_slug="vssid", brand_name="VssID",
                    lookalike_score=0.8, site_status="ACTIVE", infra={"ips": ["203.0.113.20"]}),
    ]
    ai_ok = FakeNamingAI(fail=False)
    clusters, _ = cluster_campaigns(domains, provider=ai_ok, use_ai=True)
    assert clusters[0].ai_generated_name is True
    assert clusters[0].name == "Chiến dịch giả VssID phát tán APK"
    assert "vssid" in clusters[0].pivot_suggestions

    ai_err = FakeNamingAI(fail=True)
    clusters_fb, _ = cluster_campaigns(domains, provider=ai_err, use_ai=True)
    assert clusters_fb[0].ai_generated_name is False
