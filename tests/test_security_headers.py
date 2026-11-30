from pathlib import Path

import pytest

TEMPLATES = Path(__file__).resolve().parent.parent / "templates"


@pytest.mark.django_db
def test_security_headers_are_set(client):
    response = client.get("/")
    assert response.status_code == 200
    csp = response.headers["Content-Security-Policy"]
    for directive in (
        "default-src 'none'",
        "script-src 'self'",
        "style-src 'self'",
        "frame-ancestors 'none'",
        "object-src 'none'",
        "base-uri 'none'",
    ):
        assert directive in csp
    assert "unsafe-inline" not in csp
    assert "unsafe-eval" not in csp
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["Referrer-Policy"] == "same-origin"
    assert response.headers["Cross-Origin-Opener-Policy"] == "same-origin"
    assert response.headers["Cross-Origin-Resource-Policy"] == "same-origin"
    assert "camera=()" in response.headers["Permissions-Policy"]


@pytest.mark.django_db
def test_health_endpoint(client):
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_templates_never_disable_autoescaping():
    """Device banners are attacker-controlled. Nothing may bypass HTML escaping."""
    offenders = []
    for template in TEMPLATES.rglob("*.html"):
        text = template.read_text(encoding="utf-8")
        if "|safe" in text or "autoescape off" in text or "<script" in text:
            offenders.append(str(template.relative_to(TEMPLATES)))
    assert offenders == []


def test_application_fonts_are_the_pinned_landing_fonts():
    """The application reuses the landing page's fonts: the same files, pinned by SHA-256."""
    import hashlib

    root = TEMPLATES.parent
    pinned = {}
    for line in (root / "site" / "fonts" / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        digest, name = line.split()
        pinned[name] = digest
    fonts = sorted((root / "static" / "fonts").glob("*.woff2"))
    assert fonts
    for font in fonts:
        assert hashlib.sha256(font.read_bytes()).hexdigest() == pinned[font.name], font.name
