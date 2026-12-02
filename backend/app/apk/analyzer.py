"""TẦNG 5 – Tải, cách ly và phân tích TĨNH APK (KHÔNG AI, không bao giờ cài hay chạy file).

- quarantine_apk(): chép vào kho cách ly dưới tên <sha256>.apk.quarantine, đặt chỉ-đọc.
- download_apk(): mọi request và mọi bước chuyển hướng đi qua netguard.check_url (chống SSRF),
  giới hạn dung lượng theo cấu hình, kiểm tra chữ ký ZIP và AndroidManifest.xml.
- analyze_apk(): androguard – manifest, chữ ký số, quyền, dịch vụ Trợ năng / SMS / DeviceAdmin,
  vị trí gọi API nhạy cảm, chuỗi URL/IP/Telegram/Firebase, app tài chính bị nhắm, dấu hiệu packer.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import uuid
import zipfile
from pathlib import Path

import httpx

from app.core.config import get_settings
from app.core.netguard import BlockedDestination, check_url
from app.services.brand_seed import BRANDS, EXTRA_FINANCIAL_PACKAGES

NS = "{http://schemas.android.com/apk/res/android}"

USER_AGENT_ANDROID = (
    "Mozilla/5.0 (Linux; Android 14; SM-A546E) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"
)

DANGEROUS_PERMISSIONS: dict[str, str] = {
    "android.permission.BIND_ACCESSIBILITY_SERVICE": "Điều khiển màn hình qua dịch vụ Trợ năng",
    "android.permission.READ_SMS": "Đọc tin nhắn (mã OTP)",
    "android.permission.RECEIVE_SMS": "Nhận tin nhắn đến (mã OTP)",
    "android.permission.SEND_SMS": "Tự gửi tin nhắn SMS",
    "android.permission.SYSTEM_ALERT_WINDOW": "Vẽ màn hình giả đè lên ứng dụng khác",
    "android.permission.REQUEST_INSTALL_PACKAGES": "Tự cài đặt thêm ứng dụng khác",
    "android.permission.QUERY_ALL_PACKAGES": "Liệt kê toàn bộ ứng dụng cài trên máy",
    "android.permission.FOREGROUND_SERVICE": "Chạy ngầm liên tục",
    "android.permission.READ_CONTACTS": "Đọc danh bạ điện thoại",
    "android.permission.RECORD_AUDIO": "Ghi âm micro",
    "android.permission.READ_PHONE_STATE": "Đọc thông tin thiết bị và trạng thái cuộc gọi",
    "android.permission.CALL_PHONE": "Tự động thực hiện cuộc gọi",
    "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS": "Né tiết kiệm pin để duy trì chạy ngầm",
    "android.permission.BIND_DEVICE_ADMIN": "Chiếm quyền quản trị thiết bị (chống gỡ / khoá máy)",
}

PACKER_MARKERS: tuple[str, ...] = (
    "libjiagu", "libsecexe", "libsecmain", "libDexHelper", "libprotectClass",
    "libexec.so", "libnqshield", "libtup.so", "libshell", "com.secneo", "com.qihoo.util",
    "com.tencent.StubShell", "com.bangcle", "libapssec",
)

# (lớp smali regex, phương thức regex, nhãn API nhạy cảm)
SENSITIVE_APIS: list[tuple[str, str, str]] = [
    ("Landroid/accessibilityservice/AccessibilityService;", "dispatchGesture|performGlobalAction", "accessibility.gesture"),
    ("Landroid/view/accessibility/AccessibilityNodeInfo;", "performAction|findAccessibilityNodeInfosBy.*", "accessibility.node_action"),
    ("Landroid/telephony/SmsMessage;", "createFromPdu|getMessageBody|getDisplayMessageBody", "sms.read"),
    ("Landroid/provider/Telephony\\$Sms\\$Intents;", "getMessagesFromIntent", "sms.read"),
    ("Landroid/telephony/SmsManager;", "sendTextMessage|sendMultipartTextMessage", "sms.send"),
    ("Landroid/media/projection/MediaProjectionManager;", "createScreenCaptureIntent|getMediaProjection", "screen.capture"),
    ("Landroid/content/pm/PackageManager;", "getInstalledPackages|getInstalledApplications|getLaunchIntentForPackage", "apps.enumerate"),
    ("Landroid/view/WindowManager;", "addView", "overlay.add_view"),
    ("Landroid/view/ViewManager;", "addView", "overlay.add_view"),
    ("Landroid/app/admin/DevicePolicyManager;", "lockNow|resetPassword|wipeData", "device_admin.action"),
    ("Landroid/content/ClipboardManager;", "getPrimaryClip", "clipboard.read"),
    ("Ljava/net/URL;", "openConnection", "net.http"),
    ("Ljava/net/HttpURLConnection;", "connect|getOutputStream", "net.http"),
    ("Lokhttp3/OkHttpClient;", "newCall|newWebSocket", "net.http"),
    ("Lokhttp3/Request\\$Builder;", "url", "net.http"),
    ("Ljava/net/Socket;", "<init>|connect", "net.socket"),
    ("Landroid/content/pm/PackageInstaller;", "createSession", "apps.install"),
    ("Landroid/provider/Settings\\$Secure;", "getString", "settings.read"),
]

RE_URL = re.compile(r"(?:https?|wss?)://[A-Za-z0-9.\-_:]+(?:/[^\s\"'<>]*)?")
RE_IP = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{2,5})?\b")
RE_TG = re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b")
RE_FIREBASE = re.compile(r"[a-z0-9\-]+\.firebaseio\.com|[a-z0-9\-]+\.firebasedatabase\.app", re.I)

BORING_HOSTS = (
    "schemas.android.com", "www.w3.org", "xmlpull.org", "ns.adobe.com", "apache.org",
    "google.com/", "goo.gl", "android.com", "github.com/square", "www.example.com", "xml.org",
    "play.google.com/store", "firebase.google.com",
)


class ApkDownloadError(Exception):
    """Lỗi khi tải hoặc kiểm tra định dạng tệp APK."""


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def quarantine_apk(src: str | Path, quarantine_dir: Path | None = None) -> tuple[str, Path]:
    """Chép tệp vào kho cách ly dưới tên <sha256>.apk.quarantine và đặt chỉ-đọc."""
    src_path = Path(src)
    sha = sha256_file(src_path)
    qdir = Path(quarantine_dir) if quarantine_dir is not None else get_settings().quarantine_dir
    qdir.mkdir(parents=True, exist_ok=True)
    dst = qdir / f"{sha}.apk.quarantine"
    if not dst.exists():
        shutil.copyfile(src_path, dst)
        os.chmod(dst, stat.S_IREAD)
    return sha, dst


def _is_valid_apk_zip(path: Path) -> bool:
    try:
        with open(path, "rb") as f:
            if f.read(2) != b"PK":
                return False
        with zipfile.ZipFile(path, "r") as zf:
            return "AndroidManifest.xml" in zf.namelist()
    except (OSError, zipfile.BadZipFile):
        return False


def download_apk(
    url: str,
    *,
    max_bytes: int | None = None,
    timeout: float = 60.0,
    quarantine_dir: Path | None = None,
    check_ssrf: bool = True,
) -> tuple[str, Path]:
    """Tải APK an toàn qua netguard (chặn SSRF trên mọi bước chuyển hướng) rồi cách ly.

    Ném BlockedDestination nếu đích vi phạm chính sách SSRF, hoặc ApkDownloadError nếu tải/kiểm tra thất bại.
    """
    settings = get_settings()
    limit = max_bytes if max_bytes is not None else settings.apk_max_bytes
    qdir = Path(quarantine_dir) if quarantine_dir is not None else settings.quarantine_dir
    qdir.mkdir(parents=True, exist_ok=True)

    def _on_request(request: httpx.Request) -> None:
        if check_ssrf:
            check_url(str(request.url))

    if check_ssrf:
        check_url(url)

    tmp = qdir / f"incoming-{uuid.uuid4().hex}.part"
    try:
        with httpx.Client(
            timeout=timeout,
            follow_redirects=True,
            max_redirects=settings.collect_max_redirects,
            headers={"User-Agent": USER_AGENT_ANDROID},
            event_hooks={"request": [_on_request]},
        ) as client:
            with client.stream("GET", url) as resp:
                if resp.status_code != 200:
                    raise ApkDownloadError(f"HTTP {resp.status_code} khi tải {url}")
                total = 0
                with open(tmp, "wb") as f:
                    for chunk in resp.iter_bytes():
                        total += len(chunk)
                        if total > limit:
                            raise ApkDownloadError(f"Tệp vượt giới hạn {limit} bytes")
                        f.write(chunk)
        if not _is_valid_apk_zip(tmp):
            raise ApkDownloadError("Tệp tải về không phải APK hợp lệ (thiếu chữ ký ZIP hoặc AndroidManifest.xml)")
        return quarantine_apk(tmp, quarantine_dir=qdir)
    except BlockedDestination:
        raise
    except httpx.HTTPError as exc:
        raise ApkDownloadError(f"Lỗi mạng khi tải APK: {exc}") from exc
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def build_default_brand_catalog() -> tuple[list[dict], dict[str, str]]:
    """Tạo danh mục thương hiệu & gói app tài chính mặc định từ brand_seed (dùng khi không có DB)."""
    brands_catalog: list[dict] = []
    target_packages: dict[str, str] = dict(EXTRA_FINANCIAL_PACKAGES)
    for b in BRANDS:
        apps = [
            {"package_name": pkg, "app_name": app_name, "signing_cert_sha256": None}
            for pkg, app_name in b.get("apps", [])
        ]
        for pkg, app_name in b.get("apps", []):
            target_packages[pkg] = app_name or b["name"]
        brands_catalog.append({
            "id": None,
            "slug": b["slug"],
            "name": b["name"],
            "keywords": list(b.get("keywords", [])),
            "apps": apps,
        })
    return brands_catalog, target_packages


def _components_with(a, tag: str, permission: str | None = None, action_re: str | None = None) -> list[str]:
    out: list[str] = []
    xml = a.get_android_manifest_xml()
    if xml is None:
        return out
    for el in xml.iter(tag):
        name = el.get(NS + "name") or ""
        if permission and el.get(NS + "permission") == permission:
            out.append(name)
            continue
        if action_re:
            for act in el.iter("action"):
                if re.search(action_re, act.get(NS + "name") or ""):
                    out.append(name)
                    break
    return sorted(set(out))


def _check_official(
    own_pkg: str | None,
    app_name: str | None,
    certs: list[str],
    brands_catalog: list[dict],
) -> dict:
    """Đối chiếu tên gói, tên hiển thị và chữ ký số với danh mục app chính thức."""
    cert_set = {c.lower() for c in certs}
    for b in brands_catalog:
        for app in b.get("apps", []):
            if own_pkg and own_pkg == app.get("package_name"):
                official_cert = (app.get("signing_cert_sha256") or "").lower()
                if official_cert:
                    if official_cert in cert_set:
                        return {
                            "status": "MATCH",
                            "brand_id": b.get("id"),
                            "brand_slug": b["slug"],
                            "brand_name": b["name"],
                            "note": f"Khớp chữ ký số app chính thức của {b['name']}",
                        }
                    return {
                        "status": "IMPERSONATION_CERT_MISMATCH",
                        "brand_id": b.get("id"),
                        "brand_slug": b["slug"],
                        "brand_name": b["name"],
                        "note": f"GIẢ MẠO: trùng tên gói {own_pkg} của {b['name']} nhưng KHÁC chữ ký số",
                    }
                return {
                    "status": "UNVERIFIED_CERT",
                    "brand_id": b.get("id"),
                    "brand_slug": b["slug"],
                    "brand_name": b["name"],
                    "note": f"Trùng tên gói {b['name']}; chưa có SHA-256 chữ ký chuẩn để đối chiếu",
                }
        if app_name:
            low_name = app_name.lower()
            if any(len(k) >= 4 and k.lower() in low_name for k in b.get("keywords", [])):
                return {
                    "status": "IMPERSONATION_NAME_MISMATCH",
                    "brand_id": b.get("id"),
                    "brand_slug": b["slug"],
                    "brand_name": b["name"],
                    "note": f"Tên app '{app_name}' giống {b['name']} nhưng tên gói '{own_pkg}' không phải app chính chủ",
                }
    return {"status": "NONE", "brand_id": None, "brand_slug": None, "brand_name": None, "note": None}


def analyze_apk(
    path: str | Path,
    *,
    sha: str | None = None,
    brands: list[dict] | None = None,
    target_packages: dict[str, str] | None = None,
) -> dict:
    """Phân tích tĩnh hoàn chỉnh một tệp APK bằng androguard. Trả về dict chuẩn cho Apk.static_profile."""
    from androguard.misc import AnalyzeAPK
    try:
        from loguru import logger
        logger.remove()
    except Exception:
        pass

    default_brands, default_targets = build_default_brand_catalog()
    brands_catalog = brands if brands is not None else default_brands
    targets = target_packages if target_packages is not None else default_targets

    apk_path = Path(path)
    sha = sha or sha256_file(apk_path)
    a, _d, dx = AnalyzeAPK(str(apk_path))
    limitations: list[str] = []

    certs: list[str] = []
    try:
        for c in a.get_certificates():
            certs.append(hashlib.sha256(c.dump()).hexdigest())
    except Exception as exc:
        limitations.append(f"không đọc được chữ ký số: {type(exc).__name__}")

    perms = sorted(set(a.get_permissions() or []))
    dangerous = {p: DANGEROUS_PERMISSIONS[p] for p in perms if p in DANGEROUS_PERMISSIONS}

    acc = _components_with(a, "service", permission="android.permission.BIND_ACCESSIBILITY_SERVICE")
    if acc:
        dangerous.setdefault(
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            DANGEROUS_PERMISSIONS["android.permission.BIND_ACCESSIBILITY_SERVICE"],
        )
    sms_rx = _components_with(a, "receiver", action_re=r"SMS_RECEIVED|SMS_DELIVER")
    admin_rx = _components_with(a, "receiver", permission="android.permission.BIND_DEVICE_ADMIN")
    if admin_rx:
        dangerous.setdefault(
            "android.permission.BIND_DEVICE_ADMIN",
            DANGEROUS_PERMISSIONS["android.permission.BIND_DEVICE_ADMIN"],
        )

    api_calls: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for cls, meth, label in SENSITIVE_APIS:
        for m in dx.find_methods(classname=f"^{cls}$", methodname=f"^({meth})$"):
            for caller_cls, caller_m, _off in m.get_xref_from():
                where = f"{caller_cls.name}->{caller_m.name}"
                if (label, where) in seen:
                    continue
                seen.add((label, where))
                api_calls.append({"api": label, "caller": where})

    strings = [s.get_value() for s in dx.get_strings()]
    blob = "\n".join(strings)
    urls = sorted({u for u in RE_URL.findall(blob) if not any(b in u for b in BORING_HOSTS)})[:200]
    ips = sorted({ip for ip in RE_IP.findall(blob) if not ip.startswith(("0.", "127.", "255.", "1.0.", "2.0."))})[:100]
    tg = sorted(set(RE_TG.findall(blob)))
    fb = sorted(set(RE_FIREBASE.findall(blob)))

    own_pkg = a.get_package()
    targeted = {
        pkg: name for pkg, name in targets.items()
        if pkg != own_pkg and any(pkg == s or pkg in s for s in strings)
    }

    files = a.get_files() or []
    packer = sorted({m for m in PACKER_MARKERS if any(m in f for f in files) or m in blob})
    obfuscated = bool(packer)
    if packer:
        limitations.append("phát hiện dấu hiệu packer – mã thật có thể bị giấu, phân tích tĩnh bị hạn chế")
    if len(list(dx.get_classes())) < 30 and not api_calls:
        obfuscated = True
        limitations.append("rất ít lớp mã – có thể mã nguồn được tải động hoặc đóng gói")

    app_name = None
    try:
        app_name = a.get_app_name()
    except Exception:
        limitations.append("không đọc được tên hiển thị của ứng dụng")

    version_name = None
    try:
        version_name = a.get_androidversion_name()
    except Exception:
        pass

    official_check = _check_official(own_pkg, app_name, certs, brands_catalog)

    return {
        "sha256": sha,
        "file_size": apk_path.stat().st_size,
        "package_name": own_pkg,
        "app_name": app_name,
        "version_name": version_name,
        "signing_cert_sha256": certs[0] if certs else None,
        "cert_sha256s": certs,
        "permissions": perms,
        "dangerous_permissions": dangerous,
        "accessibility_services": acc,
        "sms_receivers": sms_rx,
        "device_admin_receivers": admin_rx,
        "api_calls": api_calls,
        "urls": urls,
        "ips": ips,
        "telegram_tokens": tg,
        "firebase": fb,
        "targeted_apps": targeted,
        "packer": packer,
        "obfuscated": obfuscated,
        "official_check": official_check,
        "limitations": limitations,
    }
