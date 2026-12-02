"""Kiểm thử Tầng 5 (tải/cách ly/phân tích tĩnh APK) và Tầng 6 (luật xác minh + AI)."""
from __future__ import annotations

import stat
import zipfile
from pathlib import Path

import pytest

from app.ai.provider import AIMeta, AIProvider, Part
from app.apk.analyzer import ApkDownloadError, _is_valid_apk_zip, download_apk, quarantine_apk
from app.apk.behavior import analyze_behavior, rule_severity, verify_behaviors
from app.core.netguard import BlockedDestination


class FakeProvider(AIProvider):
    name = "fake"

    def __init__(self, responses: list[dict]):
        self._responses = list(responses)
        self.calls: list[tuple[str, list[Part]]] = []

    def complete_json(self, system: str, parts: list[Part], max_tokens: int = 2000, model: str | None = None):
        self.calls.append((system, parts))
        data = self._responses.pop(0)
        return data, AIMeta(provider="fake", model="fake-1", latency_ms=5, input_tokens=100, output_tokens=50, cost_usd=0.0)


def _trojan_profile() -> dict:
    return {
        "sha256": "a" * 64,
        "file_size": 2_500_000,
        "package_name": "com.fake.vssid.update",
        "app_name": "VssID Bảo hiểm Xã hội",
        "version_name": "2.0.1",
        "signing_cert_sha256": "b" * 64,
        "cert_sha256s": ["b" * 64],
        "permissions": [
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "android.permission.RECEIVE_SMS",
            "android.permission.SEND_SMS",
            "android.permission.SYSTEM_ALERT_WINDOW",
            "android.permission.REQUEST_INSTALL_PACKAGES",
        ],
        "dangerous_permissions": {},
        "accessibility_services": ["com.fake.vssid.AutoClickService"],
        "sms_receivers": ["com.fake.vssid.SmsSniffer"],
        "device_admin_receivers": ["com.fake.vssid.AdminRx"],
        "api_calls": [
            {"api": "accessibility.gesture", "caller": "Lcom/fake/vssid/AutoClickService;->onEvent"},
            {"api": "sms.read", "caller": "Lcom/fake/vssid/SmsSniffer;->onReceive"},
            {"api": "net.http", "caller": "Lcom/fake/vssid/SmsSniffer;->upload"},
            {"api": "overlay.add_view", "caller": "Lcom/fake/vssid/Overlay;->show"},
            {"api": "apps.enumerate", "caller": "Lcom/fake/vssid/Scanner;->scan"},
            {"api": "screen.capture", "caller": "Lcom/fake/vssid/Screen;->start"},
            {"api": "sms.send", "caller": "Lcom/fake/vssid/SmsSniffer;->forward"},
            {"api": "apps.install", "caller": "Lcom/fake/vssid/Dropper;->install"},
            {"api": "device_admin.action", "caller": "Lcom/fake/vssid/AdminRx;->lock"},
        ],
        "urls": ["https://c2.evil-vssid.cc/api/push", "https://api.telegram.org/bot123456789:ABC/sendMessage"],
        "ips": ["203.0.113.45"],
        "telegram_tokens": ["123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi"],
        "firebase": ["evil-vssid.firebaseio.com"],
        "targeted_apps": {"com.mservice.momotransfer": "MoMo", "com.VCB": "VCB Digibank"},
        "packer": [],
        "obfuscated": False,
        "official_check": {
            "status": "IMPERSONATION_NAME_MISMATCH",
            "brand_id": 1,
            "brand_slug": "vssid",
            "brand_name": "VssID / BHXH",
            "note": "Tên app 'VssID Bảo hiểm Xã hội' giống VssID / BHXH nhưng tên gói 'com.fake.vssid.update' không phải app chính chủ",
        },
        "limitations": [],
    }


def test_quarantine_and_zip_validation(tmp_path: Path):
    apk = tmp_path / "sample.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"dummy")
    assert _is_valid_apk_zip(apk)

    not_apk = tmp_path / "plain.zip"
    with zipfile.ZipFile(not_apk, "w") as zf:
        zf.writestr("readme.txt", b"hello")
    assert not _is_valid_apk_zip(not_apk)

    sha, qpath = quarantine_apk(apk, quarantine_dir=tmp_path / "quarantine")
    assert len(sha) == 64
    assert qpath.name == f"{sha}.apk.quarantine"
    assert qpath.exists()
    # Chỉ đọc (không có cờ ghi)
    assert not (qpath.stat().st_mode & stat.S_IWRITE)


@pytest.mark.parametrize("url", [
    "http://127.0.0.1/evil.apk",
    "http://localhost/evil.apk",
    "http://169.254.169.254/latest/meta-data",
    "file:///etc/passwd",
])
def test_download_apk_blocks_ssrf(url: str, tmp_path: Path):
    with pytest.raises(BlockedDestination):
        download_apk(url, quarantine_dir=tmp_path)


def test_verify_all_10_rules_on_trojan_profile():
    profile = _trojan_profile()
    verified = verify_behaviors(profile)
    keys = {v["behavior_key"] for v in verified}
    assert keys == {
        "remote_control", "otp_theft", "overlay_phishing", "bank_targeting",
        "screen_streaming", "sms_send", "dropper", "device_admin",
        "telegram_exfil", "impersonation",
    }
    assert rule_severity(keys) == "CRITICAL"


def test_benign_utility_apps_never_critical():
    # App trợ năng hợp pháp kiểu Key Mapper: có Accessibility nhưng không giả danh, không nhắm ngân hàng, không Telegram
    keymapper = {
        "sha256": "1" * 64,
        "package_name": "io.github.sds100.keymapper",
        "app_name": "Key Mapper",
        "permissions": ["android.permission.BIND_ACCESSIBILITY_SERVICE"],
        "accessibility_services": ["io.github.sds100.keymapper.MyAccessibilityService"],
        "api_calls": [
            {"api": "accessibility.gesture", "caller": "Lio/github/sds100/keymapper/Svc;->dispatch"},
        ],
        "targeted_apps": {},
        "official_check": {"status": "NONE", "brand_id": None, "brand_slug": None, "brand_name": None, "note": None},
    }
    res = analyze_behavior(keymapper, use_ai=False)
    assert res["severity"] == "MEDIUM"
    assert res["source"] == "stub"
    assert any(b["behavior_key"] == "remote_control" and b["verification_status"] == "VERIFIED" for b in res["behaviors"])


def test_ai_hypothesis_verification_and_severity_clamping():
    # App tiện ích chỉ có Trợ năng (rule_severity == MEDIUM), nhưng AI cố nâng khống lên CRITICAL và bịa thêm otp_theft
    profile = {
        "sha256": "2" * 64,
        "package_name": "org.example.helper",
        "app_name": "Helper",
        "permissions": ["android.permission.BIND_ACCESSIBILITY_SERVICE", "android.permission.READ_SMS"],
        "accessibility_services": ["org.example.helper.AccSvc"],
        "api_calls": [
            {"api": "accessibility.gesture", "caller": "Lorg/example/helper/AccSvc;->act"},
        ],
        "urls": [],
        "ips": [],
        "telegram_tokens": [],
        "firebase": [],
        "targeted_apps": {},
        "official_check": {"status": "NONE"},
    }
    fake = FakeProvider([
        {
            "hypotheses": [
                {"behavior_key": "otp_theft", "claim_vi": "Đánh cắp OTP gửi về máy chủ"},
                {"behavior_key": "crypto_mining", "claim_vi": "Đào tiền ảo ngầm"},
            ]
        },
        {
            "impersonates": None,
            "severity": "CRITICAL",  # AI cố nâng khống -> phải bị code chặn xuống MEDIUM
            "technical_summary": "Có dịch vụ Trợ năng.",
            "plain_vietnamese": "Ứng dụng có quyền trợ năng, cần kiểm tra kỹ.",
            "iocs": ["org.example.helper"],
        },
    ])

    out = analyze_behavior(profile, provider=fake, use_ai=True)
    assert out["source"] == "llm"
    assert out["severity"] == "MEDIUM"

    # Kiểm tra prompt injection defense: hồ sơ phải nằm trong thẻ <untrusted_apk_profile>
    first_prompt = fake.calls[0][1][0].text or ""
    assert "<untrusted_apk_profile>" in first_prompt

    by_key = {b["behavior_key"]: b for b in out["behaviors"]}
    # otp_theft có READ_SMS nhưng thiếu sms.read + network -> PARTIAL
    assert by_key["otp_theft"]["verification_status"] == "PARTIAL"
    assert by_key["otp_theft"]["missing_evidence"]
    # crypto_mining ngoài danh mục -> REJECTED
    assert by_key["crypto_mining"]["verification_status"] == "REJECTED"
    # remote_control LLM bỏ sót nhưng luật vẫn tự bổ sung với proposed_by="rule"
    assert by_key["remote_control"]["verification_status"] == "VERIFIED"
    assert by_key["remote_control"]["proposed_by"] == "rule"
