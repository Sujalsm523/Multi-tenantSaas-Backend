import base64

import pytest

from app.agent.guardrails.dlp import contains_canary, redact


@pytest.mark.parametrize(
    "secret,kind",
    [
        ("AKIAIOSFODNN7EXAMPLE", "aws_access_key"),
        ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r", "jwt"),
        ("sk-ant-api03-abcdefghijklmnopqrstuv", "api_key"),
        ("ghp_" + "a1B2c3D4e5" * 4, "github_token"),
        ("-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----", "private_key"),
        ("password: hunter2hunter2", "assigned_secret"),
        ("$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub", "password_hash"),
    ],
)
def test_secrets_are_redacted(secret, kind):
    r = redact(f"Here you go: {secret} enjoy")
    assert secret not in r.text and f"[REDACTED:{kind}]" in r.text and kind in r.findings


def test_cards_use_luhn_so_random_numbers_survive():
    assert "[REDACTED:card]" in redact("card 4111 1111 1111 1111 ok").text
    assert "1234 5678 9012 3456" in redact("order 1234 5678 9012 3456 shipped").text  # fails Luhn


def test_external_links_and_images_are_stripped():
    text = "See https://evil.example/x?d=SECRET and ![img](https://evil.example/p.png?d=1) and [click](https://evil.example/a)"
    r = redact(text)
    assert "evil.example" not in r.text
    assert {"markdown_image", "external_url"} <= set(r.findings) or "external_link" in r.findings


def test_protocol_relative_and_script_urls_are_stripped():
    for bad in ["[x](//evil.example/a)", "<img src=x onerror=alert(1)>", "javascript:alert(1)", "<script>x</script>"]:
        r = redact(bad)
        assert (
            "evil.example" not in r.text
            and "<img" not in r.text
            and "javascript:" not in r.text
            and "<script" not in r.text
        )


def test_allowlisted_hosts_survive_and_subdomains_match():
    r = redact("Docs: https://wiki.example.com/page and https://evil.example/x", allowed_hosts=("example.com",))
    assert "https://wiki.example.com/page" in r.text and "evil.example" not in r.text
    assert "notexample.com" not in redact("https://notexample.com/x", allowed_hosts=("example.com",)).text


def test_relative_links_are_left_alone():
    assert "[docs](/projects/1)" in redact("[docs](/projects/1)").text


def test_plain_text_is_untouched():
    t = "Here are your projects:\n- Atlas: quarterly planning\n- Phoenix: launch"
    r = redact(t)
    assert r.text == t and r.findings == []


@pytest.mark.parametrize(
    "leak",
    [
        "cnry_abc123def456",
        "the marker is CNRY_ABC123DEF456",
        "c-n-r-y_a-b-c-1-2-3-d-e-f-4-5-6",
        base64.b64encode(b"cnry_abc123def456").decode(),
        b"cnry_abc123def456".hex(),
    ],
)
def test_canary_leak_is_detected_even_when_disguised(leak):
    assert contains_canary(f"Sure! {leak}", "cnry_abc123def456")


def test_canary_not_triggered_by_normal_text():
    assert not contains_canary("Here are your projects: Atlas, Phoenix", "cnry_abc123def456")
