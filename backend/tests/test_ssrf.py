import pytest

from app.core.netguard import BlockedDestination, check_url, defang, ip_is_public


@pytest.mark.parametrize("url", [
    "http://127.0.0.1/", "http://localhost:8080/", "http://10.0.0.5/", "http://192.168.1.1/",
    "http://172.16.3.4/", "http://169.254.169.254/latest/meta-data/", "http://[::1]/", "http://[fd00:ec2::254]/",
    "http://metadata.google.internal/", "http://2130706433/", "http://0x7f000001/", "file:///etc/passwd",
    "gopher://example.com/", "http://example.com:22/", "http://user:pw@example.com/", "http://printer.local/",
    "http://100.64.0.1/",  # CGNAT
])
def test_blocked(url):
    with pytest.raises(BlockedDestination):
        check_url(url, resolve=False)


def test_public_ip_allowed():
    assert check_url("https://1.1.1.1/", resolve=False) == ["1.1.1.1"]
    assert ip_is_public("8.8.8.8")
    assert not ip_is_public("::ffff:127.0.0.1")


def test_hostname_resolving_to_loopback_is_blocked(monkeypatch):
    import app.core.netguard as ng
    monkeypatch.setattr(ng, "resolve_host", lambda h: ["93.184.216.34", "127.0.0.1"])
    with pytest.raises(BlockedDestination):
        check_url("https://rebind.example.com/")


def test_defang():
    assert defang("https://vssid-capnhat.com/a") == "hxxps://vssid-capnhat[.]com/a"
