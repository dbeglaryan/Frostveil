"""Tests for IOC/threat intelligence engine — DGA, homoglyphs, typosquatting."""
import pytest
from modules.ioc_engine import (
    analyze_all, scan_url, _is_dga_domain, _detect_homoglyphs, _detect_typosquat,
)


class TestDGADetection:
    def test_normal_domain(self):
        is_dga, score, reason = _is_dga_domain("google.com")
        assert is_dga is False

    def test_normal_domain_with_words(self):
        is_dga, score, reason = _is_dga_domain("stackoverflow.com")
        assert is_dga is False

    def test_dga_random(self):
        # High entropy, high consonant ratio, unusual bigrams
        is_dga, score, reason = _is_dga_domain("qxzjvbnjmkpt.com")
        assert is_dga is True

    def test_dga_long_random(self):
        is_dga, score, reason = _is_dga_domain("qxzwvbnjmk.net")
        assert is_dga is True

    def test_short_domain(self):
        # Too short for DGA detection
        is_dga, score, reason = _is_dga_domain("ab.com")
        assert is_dga is False


class TestHomoglyphDetection:
    @pytest.mark.parametrize("host", [
        "google.com", "www.google.com", "library.test", "school.example", "mail.example",
        "localhost", "10.0.0.1", "travel2010.example",
    ])
    def test_ordinary_letters_and_digits_are_not_lookalikes(self, host):
        assert _detect_homoglyphs(host) == []

    @pytest.mark.parametrize("host", ["g\u043e\u043egle.com", "xn--ggle-55da.com"])
    def test_foreign_letter_inside_a_latin_name(self, host):
        assert len(_detect_homoglyphs(host)) > 0

    def test_whole_name_in_lookalike_letters(self):
        # "аррле"-style: every letter is Cyrillic but reads as a known brand
        assert len(_detect_homoglyphs("\u0440\u0430\u0443\u0440\u0430l.com")) > 0

    @pytest.mark.parametrize("host", ["\u043f\u043e\u0447\u0442\u0430.\u0440\u0444", "\u057a\u0561\u0574\u0561.\u0570\u0561\u0575"])
    def test_ordinary_foreign_names_are_not_flagged(self, host):
        assert _detect_homoglyphs(host) == []


class TestOrdinaryBrowsing:
    def test_everyday_sites_raise_no_alert(self):
        urls = ["https://www.google.com/", "https://outlook.live.com/", "https://www.walmart.com/",
                "https://library.test/", "https://mail.google.com/mail/u/0/", "https://en.wikipedia.org/wiki/Main"]
        rows = [{"artifact": "history", "url": u, "title": "", "browser": "chrome",
                 "visit_time_utc": "2026-12-01T18:00:00+00:00"} for u in urls]
        result = analyze_all(rows)
        assert result["critical_findings"] == []
        assert result["overall_risk_level"] not in ("HIGH", "CRITICAL")

    @pytest.mark.parametrize("url", ["https://g00gle.com/", "https://www.paypa1.com/login"])
    def test_real_imitations_are_still_caught(self, url):
        assert any(f["type"] in ("typosquatting", "homoglyph_phishing") for f in scan_url(url))

    def test_lookalike_of_a_trusted_name_is_not_trusted(self):
        assert scan_url("https://google.com.g\u043eogle.com/") != []


class TestTyposquatting:
    def test_exact_match(self):
        result = _detect_typosquat("google.com")
        # Exact match should not flag
        assert result == []

    def test_typosquat_google(self):
        result = _detect_typosquat("gooogle.com")
        assert len(result) > 0

    def test_unrelated_domain(self):
        result = _detect_typosquat("mycooldomain.com")
        # Very different from any major domain
        assert result == []


class TestURLScanning:
    def test_clean_url(self):
        # google.com is in the whitelist — use bare domain so netloc matches exactly
        result = scan_url("https://google.com/search?q=python")
        assert result == []

    def test_suspicious_ip_url(self):
        result = scan_url("http://192.168.1.100/login.php")
        assert len(result) > 0

    def test_data_uri(self):
        result = scan_url("data:text/html;base64,PHNjcmlwdD4=")
        assert len(result) > 0

    def test_empty_url(self):
        result = scan_url("")
        assert result == []
