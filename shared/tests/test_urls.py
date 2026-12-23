from udcs_shared.urls import is_loopback_host


def test_is_loopback_host():
    for host in ("localhost", "127.0.0.1", "127.5.5.5", "::1"):
        assert is_loopback_host(host) is True, host
    for host in ("0.0.0.0", "10.0.0.1", "example.com", ""):  # noqa: S104
        assert is_loopback_host(host) is False, host
