"""Manifest signing must not claim more assurance than it provides."""
import hashlib
import hmac
import json
from pathlib import Path

import pytest

from modules import utils


def test_without_a_key_it_is_an_honest_integrity_checksum(tmp_path):
    m = tmp_path / "manifest.json"
    m.write_text('{"a": 1}', encoding="utf-8")
    utils.sign_manifest(str(m))
    sig = json.loads((tmp_path / "manifest.json.sig").read_text(encoding="utf-8"))
    # it is a plain checksum of the file, labelled as such
    assert sig["type"] == "integrity-checksum"
    assert sig["value"] == hashlib.sha256(m.read_bytes()).hexdigest()
    # and it does not claim to be tamper-proof
    note = sig["note"].lower()
    assert "not" in note and ("tamper" in note or "proof" in note or "forge" in note)


def test_a_machine_derived_key_is_not_passed_off_as_a_real_signature(tmp_path):
    # The old scheme derived the HMAC key from the public hostname/user, which is
    # printed in the manifest, so anyone could forge it. That must no longer be
    # presented as a signature.
    m = tmp_path / "manifest.json"
    m.write_text("{}", encoding="utf-8")
    utils.sign_manifest(str(m))
    sig = json.loads((tmp_path / "manifest.json.sig").read_text(encoding="utf-8"))
    assert sig["type"] != "hmac-sha256" or sig.get("keyed") is True


def test_a_supplied_secret_gives_a_real_keyed_signature(tmp_path):
    m = tmp_path / "manifest.json"
    m.write_text('{"case": "x"}', encoding="utf-8")
    secret = b"a-secret-only-the-examiner-knows"
    utils.sign_manifest(str(m), key=secret)
    sig = json.loads((tmp_path / "manifest.json.sig").read_text(encoding="utf-8"))
    assert sig["type"] == "hmac-sha256" and sig["keyed"] is True
    expected = hmac.new(secret, m.read_bytes(), hashlib.sha256).hexdigest()
    assert sig["signature"] == expected
    # a wrong key does not verify
    wrong = hmac.new(b"wrong", m.read_bytes(), hashlib.sha256).hexdigest()
    assert sig["signature"] != wrong
