import pytest

from core.target import validate_target


def test_private_ip():
    info = validate_target("192.168.56.101")
    assert info.target_type == "private_ip"
    assert info.is_ip is True
    assert info.is_private is True
    assert info.is_public is False
    assert info.is_domain is False
    assert info.is_url is False
    assert info.hostname == "192.168.56.101"
    assert info.active_scan_allowed is True
    assert info.passive_recon_recommended is False


def test_public_ip():
    info = validate_target("8.8.8.8")
    assert info.target_type == "public_ip"
    assert info.is_ip is True
    assert info.is_private is False
    assert info.is_public is True
    assert info.active_scan_allowed is False
    assert info.passive_recon_recommended is True


def test_domain():
    info = validate_target("example.com")
    assert info.target_type == "domain"
    assert info.is_ip is False
    assert info.is_domain is True
    assert info.is_url is False
    assert info.hostname == "example.com"
    assert info.active_scan_allowed is False
    assert info.passive_recon_recommended is True


def test_url_http():
    info = validate_target("http://example.com")
    assert info.is_url is True
    assert info.scheme == "http"
    assert info.hostname == "example.com"
    assert info.is_domain is True


def test_url_https_with_path():
    info = validate_target("https://example.com/some/path")
    assert info.is_url is True
    assert info.scheme == "https"
    assert info.hostname == "example.com"
    assert info.normalized_target == "example.com"


def test_url_with_private_ip():
    info = validate_target("http://192.168.1.1")
    assert info.is_url is True
    assert info.is_ip is True
    assert info.is_private is True
    assert info.active_scan_allowed is True


def test_invalid_target():
    with pytest.raises(ValueError):
        validate_target("texto inválido")


def test_invalid_target_random_string():
    with pytest.raises(ValueError):
        validate_target("not_a_target!!!")


def test_whitespace_stripped():
    info = validate_target("  192.168.56.101  ")
    assert info.hostname == "192.168.56.101"
