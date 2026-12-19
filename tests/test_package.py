import django_cloudflare_access


def test_version_is_set() -> None:
    assert django_cloudflare_access.__version__
