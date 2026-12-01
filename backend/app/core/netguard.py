"""Chống SSRF: mọi truy cập ra ngoài (trình duyệt thu thập, tải APK, RDAP...) phải qua đây.

- Chỉ http/https, cổng 80/443/8080/8443.
- Phân giải DNS rồi chặn nếu BẤT KỲ địa chỉ nào là private/loopback/link-local/multicast/reserved,
  hoặc là endpoint metadata đám mây (169.254.169.254, fd00:ec2::254, metadata.google.internal...).
- Kiểm tra lại cho TỪNG request con và từng bước chuyển hướng (Playwright route + httpx event hook)
  để chống DNS rebinding / redirect vào mạng nội bộ.
"""
from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit

ALLOWED_SCHEMES = {"http", "https"}
ALLOWED_PORTS = {80, 443, 8080, 8443}
BLOCKED_HOSTNAMES = {
    "localhost", "metadata.google.internal", "metadata", "instance-data", "instance-data.ec2.internal",
    "kubernetes.default", "kubernetes.default.svc",
}
BLOCKED_SUFFIXES = (".local", ".internal", ".localhost", ".lan", ".home.arpa", ".svc", ".cluster.local")
METADATA_IPS = {ipaddress.ip_address("169.254.169.254"), ipaddress.ip_address("fd00:ec2::254"),
                ipaddress.ip_address("100.100.100.200")}


class BlockedDestination(Exception):
    pass


class UnresolvableHost(BlockedDestination):
    """Tên miền chưa/không phân giải được – không phải vi phạm chính sách, chỉ là chưa truy cập được."""


def ip_is_public(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    if addr in METADATA_IPS:
        return False
    if (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast
            or addr.is_reserved or addr.is_unspecified):
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.is_site_local:
        return False
    return addr.is_global


def resolve_host(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        raise UnresolvableHost(f"Không phân giải được tên miền: {host}") from e
    return sorted({i[4][0] for i in infos})


def check_url(url: str, resolve: bool = True) -> list[str]:
    """Trả về danh sách IP đã kiểm tra; ném BlockedDestination nếu không an toàn."""
    parts = urlsplit(url)
    if parts.scheme.lower() not in ALLOWED_SCHEMES:
        raise BlockedDestination(f"Giao thức không được phép: {parts.scheme}")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise BlockedDestination("URL không có host")
    if parts.username or parts.password:
        raise BlockedDestination("URL chứa thông tin đăng nhập")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    if port not in ALLOWED_PORTS:
        raise BlockedDestination(f"Cổng không được phép: {port}")
    if host in BLOCKED_HOSTNAMES or host.endswith(BLOCKED_SUFFIXES):
        raise BlockedDestination(f"Host nội bộ bị chặn: {host}")
    # host là IP trực tiếp
    try:
        ipaddress.ip_address(host.strip("[]"))
        if not ip_is_public(host.strip("[]")):
            raise BlockedDestination(f"Địa chỉ IP không công khai: {host}")
        return [host]
    except ValueError:
        pass
    # chặn dạng số nguyên/hex/octal kiểu http://2130706433/
    if host.replace(".", "").isdigit() or host.startswith("0x"):
        raise BlockedDestination(f"Định dạng IP bất thường: {host}")
    if not resolve:
        return []
    ips = resolve_host(host)
    bad = [ip for ip in ips if not ip_is_public(ip)]
    if bad:
        raise BlockedDestination(f"{host} phân giải về địa chỉ nội bộ/không công khai: {', '.join(bad)}")
    return ips


def defang(value: str) -> str:
    """hxxps://vssid-capnhat[.]com – hiển thị an toàn, không bấm được."""
    v = value.replace("https://", "hxxps://").replace("http://", "hxxp://")
    return v.replace(".", "[.]")
