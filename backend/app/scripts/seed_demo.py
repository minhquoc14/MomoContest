"""Tạo bộ dữ liệu mẫu gắn nhãn rõ ràng DataOrigin.DEMO để giám khảo trải nghiệm đủ Tầng 1–8 ngay lập tức.

Chạy: python -m app.scripts.seed_demo
Tuyệt đối không trộn vào dữ liệu thật (DataOrigin.LIVE): mọi bản ghi đều có data_origin = DEMO.
"""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import select

from app.core.db import session_scope
from app.models import (
    Apk, ApkBehavior, ApkPermission, Brand, Case, CaseEvidence, CaseStatus, DataOrigin,
    Domain, DomainStatus, Indicator, RiskLevel, SiteStatus, Snapshot, Verdict, WebsiteAnalysis,
)
from app.services.campaign import correlate_campaigns


def seed_demo() -> None:
    with session_scope() as db:
        if db.scalar(select(Domain).where(Domain.data_origin == DataOrigin.DEMO).limit(1)):
            print("Dữ liệu DEMO đã tồn tại, bỏ qua.")
            return

        vssid = db.scalar(select(Brand).where(Brand.slug == "vssid"))
        momo = db.scalar(select(Brand).where(Brand.slug == "momo"))
        thue = db.scalar(select(Brand).where(Brand.slug == "thue"))

        d1 = Domain(
            name="vssid-capnhat-bhxh.cc",
            source="demo",
            first_seen=datetime(2026, 11, 28, 8, 15, tzinfo=timezone.utc),
            cert_not_before=datetime(2026, 11, 28, 7, 50, tzinfo=timezone.utc),
            suspected_brand_id=vssid.id if vssid else None,
            lookalike_score=0.88,
            scoring={
                "matched_keywords": ["vssid", "bhxh"],
                "suspicious_patterns": ["lure:capnhat", "risky_tld:.cc"],
                "filtering_explanation": "Chứa từ khoá thương hiệu VssID/BHXH + từ mồi 'capnhat' + đuôi .cc giá rẻ.",
            },
            risk_score=0.91,
            risk_level=RiskLevel.CRITICAL,
            status=DomainStatus.ANALYZED,
            site_status=SiteStatus.ACTIVE,
            verdict=Verdict.CONFIRMED_PHISHING,
            data_origin=DataOrigin.DEMO,
        )
        d2 = Domain(
            name="bhxh-taive-android.xyz",
            source="demo",
            first_seen=datetime(2026, 11, 29, 9, 30, tzinfo=timezone.utc),
            cert_not_before=datetime(2026, 11, 29, 9, 10, tzinfo=timezone.utc),
            suspected_brand_id=vssid.id if vssid else None,
            lookalike_score=0.84,
            scoring={
                "matched_keywords": ["bhxh"],
                "suspicious_patterns": ["lure:taiapp", "risky_tld:.xyz"],
                "filtering_explanation": "Chứa từ khoá BHXH + từ mồi tải app trên đuôi .xyz.",
            },
            risk_score=0.86,
            risk_level=RiskLevel.CRITICAL,
            status=DomainStatus.ANALYZED,
            site_status=SiteStatus.ACTIVE,
            verdict=Verdict.CONFIRMED_PHISHING,
            data_origin=DataOrigin.DEMO,
        )
        d3 = Domain(
            name="momo-hoantien-uudai.top",
            source="demo",
            first_seen=datetime(2026, 11, 30, 14, 5, tzinfo=timezone.utc),
            cert_not_before=datetime(2026, 11, 30, 13, 45, tzinfo=timezone.utc),
            suspected_brand_id=momo.id if momo else None,
            lookalike_score=0.82,
            scoring={
                "matched_keywords": ["momo"],
                "suspicious_patterns": ["lure:hoantien", "lure:uudai", "risky_tld:.top"],
                "filtering_explanation": "Chứa từ khoá MoMo + 2 từ mồi hoàn tiền/ưu đãi + đuôi .top.",
            },
            risk_score=0.74,
            risk_level=RiskLevel.HIGH,
            status=DomainStatus.ANALYZED,
            site_status=SiteStatus.ACTIVE,
            verdict=Verdict.SUSPICIOUS,
            data_origin=DataOrigin.DEMO,
        )
        d4 = Domain(
            name="cucthue-etax1.cc",
            source="demo",
            first_seen=datetime(2026, 11, 27, 6, 0, tzinfo=timezone.utc),
            cert_not_before=datetime(2026, 11, 27, 5, 40, tzinfo=timezone.utc),
            suspected_brand_id=thue.id if thue else None,
            lookalike_score=0.79,
            scoring={
                "matched_keywords": ["cucthue", "etax"],
                "suspicious_patterns": ["risky_tld:.cc"],
                "filtering_explanation": "Chứa từ khoá Cục Thuế / eTax trên đuôi .cc.",
            },
            risk_score=0.62,
            risk_level=RiskLevel.HIGH,
            status=DomainStatus.CANDIDATE,
            site_status=SiteStatus.UNREACHABLE,
            verdict=Verdict.UNKNOWN,
            data_origin=DataOrigin.DEMO,
        )
        d5 = Domain(
            name="cucthue-etax2.cc",
            source="demo",
            first_seen=datetime(2026, 11, 27, 6, 12, tzinfo=timezone.utc),
            cert_not_before=datetime(2026, 11, 27, 6, 0, tzinfo=timezone.utc),
            suspected_brand_id=thue.id if thue else None,
            lookalike_score=0.79,
            scoring={
                "matched_keywords": ["cucthue", "etax"],
                "suspicious_patterns": ["risky_tld:.cc"],
                "filtering_explanation": "Chứa từ khoá Cục Thuế / eTax trên đuôi .cc.",
            },
            risk_score=0.60,
            risk_level=RiskLevel.MEDIUM,
            status=DomainStatus.CANDIDATE,
            site_status=SiteStatus.UNREACHABLE,
            verdict=Verdict.UNKNOWN,
            data_origin=DataOrigin.DEMO,
        )
        db.add_all([d1, d2, d3, d4, d5])
        db.flush()

        s1 = Snapshot(
            domain_id=d1.id,
            url="https://vssid-capnhat-bhxh.cc",
            final_url="https://vssid-capnhat-bhxh.cc/tai-app",
            http_status=200,
            title="Cổng cập nhật ứng dụng VssID – Bảo hiểm xã hội",
            site_status=SiteStatus.ACTIVE,
            favicon_hash="9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d",
            html_sha256="11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff",
            html_simhash="0f0f0f0f0f0f0f0f",
            apk_links=[{"url": "https://vssid-capnhat-bhxh.cc/dl/VssID_v2.6.apk", "source": "link"}],
            infra={
                "ips": ["203.0.113.42"],
                "asn": {"asn": "AS64512", "as_name": "DEMO-BULLETPROOF-HOST"},
                "behind_cloudflare": False,
                "nameservers": ["ns1.demo-scam-dns.net", "ns2.demo-scam-dns.net"],
                "rdap": {"registrar": "Demo Registrar Ltd.", "registered": "2026-11-28"},
            },
        )
        s2 = Snapshot(
            domain_id=d2.id,
            url="https://bhxh-taive-android.xyz",
            final_url="https://bhxh-taive-android.xyz/install",
            http_status=200,
            title="Tải ứng dụng BHXH VssID phiên bản mới",
            site_status=SiteStatus.ACTIVE,
            favicon_hash="9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d",
            html_simhash="0f0f0f0f0f0f0f0c",
            apk_links=[{"url": "https://bhxh-taive-android.xyz/files/VssID_v2.6.apk", "source": "link"}],
            infra={
                "ips": ["203.0.113.42"],
                "asn": {"asn": "AS64512", "as_name": "DEMO-BULLETPROOF-HOST"},
                "behind_cloudflare": False,
                "nameservers": ["ns1.demo-scam-dns.net", "ns2.demo-scam-dns.net"],
                "rdap": {"registrar": "Demo Registrar Ltd.", "registered": "2026-11-28"},
            },
        )
        s3 = Snapshot(
            domain_id=d3.id,
            url="https://momo-hoantien-uudai.top",
            final_url="https://momo-hoantien-uudai.top/xac-thuc",
            http_status=200,
            title="Nhận hoàn tiền ưu đãi MoMo – Xác thực OTP",
            site_status=SiteStatus.ACTIVE,
            infra={
                "ips": ["198.51.100.77"],
                "asn": {"asn": "AS64513", "as_name": "DEMO-CLOUD-HOST"},
                "behind_cloudflare": False,
                "nameservers": ["ns1.demo-other.net"],
                "rdap": {"registrar": "Demo Cloud Registrar", "registered": "2026-11-30"},
            },
        )
        db.add_all([s1, s2, s3])
        db.flush()

        db.add_all([
            WebsiteAnalysis(
                snapshot_id=s1.id, domain_id=d1.id, provider="demo", model="demo-verified",
                validated_output={
                    "impersonated_brand": "VssID / BHXH",
                    "scam_scenario": "app_download",
                    "asks_for": ["phone", "id_document"],
                    "apk_download_available": True,
                    "verdict": "SUSPICIOUS",
                    "summary_vi": "Trang giả mạo Cổng BHXH, phát tán tệp APK ngoài Google Play với tên gói không chính chủ.",
                    "phishing_indicators": [
                        {"indicator": "Phát tán tệp cài đặt Android (.apk) ngoài kho chính thức", "evidence_type": "url",
                         "quote": "https://vssid-capnhat-bhxh.cc/dl/VssID_v2.6.apk", "verified_by_code": True},
                        {"indicator": "Tiêu đề giả danh cơ quan Bảo hiểm xã hội", "evidence_type": "text",
                         "quote": "Cổng cập nhật ứng dụng VssID – Bảo hiểm xã hội", "verified_by_code": True},
                    ],
                },
                dropped_indicators=[],
                risk_score=0.91,
                risk_breakdown={"lookalike": 0.88, "vlm_component": 0.92, "apk_present": True},
                verdict=Verdict.CONFIRMED_PHISHING,
                confidence=0.94,
            ),
            WebsiteAnalysis(
                snapshot_id=s3.id, domain_id=d3.id, provider="demo", model="demo-verified",
                validated_output={
                    "impersonated_brand": "MoMo",
                    "scam_scenario": "fake_refund",
                    "asks_for": ["phone", "otp", "pin"],
                    "apk_download_available": False,
                    "verdict": "SUSPICIOUS",
                    "summary_vi": "Trang dụ nhận hoàn tiền MoMo và yêu cầu nhập mã OTP/PIN.",
                    "phishing_indicators": [
                        {"indicator": "Yêu cầu nhập OTP để nhận hoàn tiền", "evidence_type": "text",
                         "quote": "Nhận hoàn tiền ưu đãi MoMo – Xác thực OTP", "verified_by_code": True},
                    ],
                },
                dropped_indicators=[],
                risk_score=0.74,
                risk_breakdown={"lookalike": 0.82, "vlm_component": 0.78, "apk_present": False},
                verdict=Verdict.SUSPICIOUS,
                confidence=0.86,
            ),
        ])

        demo_sha = "d0e1m2o3a4p5k60718293a4b5c6d7e8f90123456789abcdef0123456789abcde"
        apk = Apk(
            sha256=demo_sha,
            source="demo",
            source_url="https://vssid-capnhat-bhxh.cc/dl/VssID_v2.6.apk",
            first_seen_domain_id=d1.id,
            file_size=4_820_416,
            quarantine_path=f"quarantine/{demo_sha}.apk.quarantine",
            package_name="com.vssid.bhxh.capnhat.demo",
            app_name="VssID – Bảo hiểm xã hội (Mẫu DEMO)",
            version_name="2.6.0",
            signing_cert_sha256="c0e1r2t3456789abcdef0123456789abcdef0123456789abcdef0123456789ab",
            impersonated_brand_id=vssid.id if vssid else None,
            static_profile={
                "package_name": "com.vssid.bhxh.capnhat.demo",
                "app_name": "VssID – Bảo hiểm xã hội (Mẫu DEMO)",
                "cert_sha256s": ["c0e1r2t3456789abcdef0123456789abcdef0123456789abcdef0123456789ab"],
                "targeted_apps": {
                    "com.mservice.momotransfer": "MoMo",
                    "com.VCB": "VCB Digibank",
                    "vn.com.techcombank.bb.app": "Techcombank Mobile",
                    "com.mbmobile": "MB Bank",
                },
                "urls": ["https://c2.demo-scam-ctrl.cc/api/v1/report"],
                "ips": ["203.0.113.42"],
                "official_check": {
                    "status": "IMPERSONATION_NAME_MISMATCH",
                    "brand_name": "VssID / BHXH",
                    "note": "Tên app giống VssID / BHXH nhưng tên gói 'com.vssid.bhxh.capnhat.demo' không phải com.bhxhapp",
                },
            },
            verdict={
                "c2": ["c2.demo-scam-ctrl.cc", "203.0.113.42"],
                "source": "demo",
                "report": {
                    "impersonates": "VssID / BHXH",
                    "severity": "CRITICAL",
                    "technical_summary": (
                        "[DEMO] Package com.vssid.bhxh.capnhat.demo giả danh VssID, khai báo AccessibilityService "
                        "kèm dispatchGesture, đọc SMS và gửi mạng trong cùng lớp SmsRelay, nhắm 4 app tài chính VN."
                    ),
                    "plain_vietnamese": (
                        "[DỮ LIỆU MẪU DEMO] Ứng dụng giả mạo VssID có khả năng chiếm quyền điều khiển màn hình "
                        "và đọc trộm mã OTP ngân hàng/ví MoMo. Tuyệt đối không cài đặt; nếu đã cài hãy ngắt mạng, "
                        "gỡ ứng dụng và liên hệ ngân hàng ngay."
                    ),
                    "iocs": ["com.vssid.bhxh.capnhat.demo", demo_sha, "c2.demo-scam-ctrl.cc", "203.0.113.42"],
                },
            },
            severity=RiskLevel.CRITICAL,
            obfuscated=False,
            limitations=["Đây là bản ghi dữ liệu mẫu (DataOrigin.DEMO) để minh hoạ giao diện."],
            analysis_status="DONE",
            analyzed_at=datetime.now(timezone.utc),
            data_origin=DataOrigin.DEMO,
        )
        db.add(apk)
        db.flush()

        db.add_all([
            ApkPermission(apk_id=apk.id, permission="android.permission.BIND_ACCESSIBILITY_SERVICE", dangerous=True,
                          description_vi="Điều khiển màn hình qua dịch vụ Trợ năng"),
            ApkPermission(apk_id=apk.id, permission="android.permission.RECEIVE_SMS", dangerous=True,
                          description_vi="Nhận tin nhắn đến (mã OTP)"),
            ApkPermission(apk_id=apk.id, permission="android.permission.SYSTEM_ALERT_WINDOW", dangerous=True,
                          description_vi="Vẽ màn hình giả đè lên ứng dụng khác"),
            ApkPermission(apk_id=apk.id, permission="android.permission.INTERNET", dangerous=False, description_vi=None),
        ])
        db.add_all([
            ApkBehavior(
                apk_id=apk.id, behavior_key="remote_control",
                hypothesis="Điều khiển điện thoại từ xa qua dịch vụ Trợ năng",
                proposed_by="rule", verification_status="VERIFIED",
                evidence=["khai báo dịch vụ Trợ năng: com.vssid.bhxh.AutoService", "gọi hành động Trợ năng tại Lcom/vssid/bhxh/AutoService;->onEvent"],
                missing_evidence=[], confidence=0.95,
            ),
            ApkBehavior(
                apk_id=apk.id, behavior_key="otp_theft",
                hypothesis="Đánh cắp mã OTP từ tin nhắn và gửi ra máy chủ điều khiển",
                proposed_by="rule", verification_status="VERIFIED",
                evidence=["có quyền đọc/nhận tin nhắn SMS", "cùng lớp vừa đọc SMS vừa gửi mạng: Lcom/vssid/bhxh/SmsRelay;"],
                missing_evidence=[], confidence=0.95,
            ),
            ApkBehavior(
                apk_id=apk.id, behavior_key="bank_targeting",
                hypothesis="Nhắm vào ứng dụng ví MoMo và ngân hàng Việt Nam",
                proposed_by="rule", verification_status="VERIFIED",
                evidence=["chứa tên gói app tài chính mục tiêu: com.mservice.momotransfer, com.VCB, vn.com.techcombank.bb.app, com.mbmobile"],
                missing_evidence=[], confidence=0.95,
            ),
            ApkBehavior(
                apk_id=apk.id, behavior_key="impersonation",
                hypothesis="Giả danh ứng dụng chính chủ VssID / BHXH",
                proposed_by="rule", verification_status="VERIFIED",
                evidence=["Tên app giống VssID / BHXH nhưng tên gói 'com.vssid.bhxh.capnhat.demo' không phải com.bhxhapp"],
                missing_evidence=[], confidence=0.95,
            ),
        ])
        db.add(Indicator(
            type="sha256", value=demo_sha, source_entity=f"apk:{apk.id}",
            context={"package_name": apk.package_name, "severity": "CRITICAL"}, data_origin=DataOrigin.DEMO,
        ))
        db.flush()

        campaigns = correlate_campaigns(db, origin=DataOrigin.DEMO, min_size=2, min_lookalike=0.5, use_ai=False)
        top_camp = campaigns[0] if campaigns else None

        case = Case(
            title="[DEMO] Chiến dịch giả VssID phát tán APK chiếm quyền & đánh cắp OTP",
            status=CaseStatus.PENDING,
            priority_score=0.95,
            domain_id=d1.id,
            apk_id=apk.id,
            campaign_id=top_camp.id if top_camp else None,
            detected_at=datetime.now(timezone.utc),
            data_origin=DataOrigin.DEMO,
        )
        db.add(case)
        db.flush()
        db.add(CaseEvidence(
            case_id=case.id, kind="apk", ref_id=apk.id,
            summary="4 hành vi nguy hiểm đã xác minh bằng luật tất định (Trợ năng, đánh cắp OTP, nhắm MoMo/ngân hàng, giả danh VssID).",
            data={"sha256": demo_sha, "severity": "CRITICAL"},
        ))
    print("Seed dữ liệu DEMO xong.")


if __name__ == "__main__":
    seed_demo()
