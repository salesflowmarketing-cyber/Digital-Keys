"""Tests for POST /v1/reveal and the per-record origin allowlist.

This route hands out plaintext — it is the one place the "agents never see
the secret" guarantee is deliberately traded for Autofill on Android. It had
no tests at all; these pin the properties the design claims:

  * control channel only (the agent listener does not have the route)
  * bearer token required
  * vault passphrase is a second factor
  * an origin must be on the record's allowlist, or explicitly approved
  * an empty origin is refused (it used to sail through approve_new_origin)
  * approval persists in the vault
  * the audit trail records the event and never the secret
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from digital_keys import control  # noqa: E402
from digital_keys.broker import BrokerConfig  # noqa: E402
from digital_keys.records import Category, Provider, Record, SecretKind  # noqa: E402
from digital_keys.server import BrokerRuntime  # noqa: E402
from digital_keys.vault import Vault  # noqa: E402

SECRET = "sk-reveal-TESTKEY-0123456789abcdef"
PASS = "reveal test pass phrase"
APP_ORIGIN = "app:com.example.app"


def _build():
    tmp = tempfile.mkdtemp()
    os.environ["DIGITAL_KEYS_RUNTIME_DIR"] = os.path.join(tmp, "run")
    vpath = os.path.join(tmp, "vault.json")
    v = Vault.create(vpath, PASS)
    with v.unlock(PASS) as h:
        rec = h.put(
            Record(
                id="",
                category=Category.CUSTOM,
                kind=SecretKind.API_KEY,
                label="Reveal test",
                secret=SECRET,
                username="benaiah",
                provider_id="custom",
            )
        )
        h.add_provider(
            Provider(
                id="custom",
                label="Custom",
                category=Category.CUSTOM,
                base_url="https://api.example.com",
                auth_style="bearer",
            )
        )
    cfg = BrokerConfig(vault_path=vpath, unlock_fn=lambda: PASS, allow_private_for_custom=False)
    rt = BrokerRuntime(cfg, lambda: PASS, port=0, control_transport="tcp").start()
    return rt, rec.id, vpath


def _http(port, path, payload=None, method="GET", token=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=json.dumps(payload).encode() if payload is not None else None,
        method=method,
        headers=headers,
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        body = e.read().decode()
        return e.code, json.loads(body) if body else {}


def _reveal_body(record_id, origin, approve=False, passphrase=PASS):
    return {
        "record_id": record_id,
        "passphrase": passphrase,
        "origin": origin,
        "approve_new_origin": approve,
    }


def test_reveal_is_control_only():
    rt, rid, _ = _build()
    try:
        status, _ = _http(rt.port, "/v1/reveal", _reveal_body(rid, APP_ORIGIN), method="POST")
        assert status == 404, f"agent listener served /v1/reveal: {status}"
    finally:
        rt.stop()


def test_control_serves_health_and_providers():
    rt, rid, _ = _build()
    try:
        cport = rt.control.port
        status, body = _http(cport, "/v1/health")
        assert status == 200 and body.get("ok") is True

        token = control.load_token()
        status, body = _http(cport, "/v1/providers", token=token)
        assert status == 200
        recs = body["providers"][0]["records"]
        assert recs[0]["id"] == rid
        assert isinstance(recs[0]["origins"], list)

        # metadata only — no secret anywhere in the payload
        assert SECRET not in json.dumps(body)

        # the agent listener serves the same list WITHOUT the allowlist
        status, agent_body = _http(rt.port, "/v1/providers")
        assert status == 200
        assert "origins" not in json.dumps(agent_body)
    finally:
        rt.stop()


def test_reveal_requires_token():
    rt, rid, _ = _build()
    try:
        status, _ = _http(rt.control.port, "/v1/reveal", _reveal_body(rid, APP_ORIGIN), method="POST")
        assert status == 401
    finally:
        rt.stop()


def test_reveal_requires_passphrase():
    rt, rid, _ = _build()
    try:
        token = control.load_token()
        status, _ = _http(
            rt.control.port,
            "/v1/reveal",
            _reveal_body(rid, APP_ORIGIN, passphrase="wrong passphrase"),
            method="POST",
            token=token,
        )
        assert status == 401
    finally:
        rt.stop()


def test_unknown_origin_is_refused_then_approved_and_persisted():
    rt, rid, vpath = _build()
    try:
        token = control.load_token()
        cport = rt.control.port

        status, body = _http(
            cport, "/v1/reveal", _reveal_body(rid, APP_ORIGIN), method="POST", token=token
        )
        assert status == 403, body
        assert "secret" not in body

        status, body = _http(
            cport,
            "/v1/reveal",
            _reveal_body(rid, APP_ORIGIN, approve=True),
            method="POST",
            token=token,
        )
        assert status == 200, body
        assert body["secret"] == SECRET
        assert body["username"] == "benaiah"

        # the approval is on disk, not just in memory
        v = Vault(vpath)
        with v.unlock(PASS) as h:
            assert APP_ORIGIN in h.get(rid).allowed_origins

        # and it is visible to the approval UI through /v1/providers
        status, body = _http(cport, "/v1/providers", token=token)
        assert APP_ORIGIN in body["providers"][0]["records"][0]["origins"]

        # a second reveal for the same origin needs no re-approval ...
        status, body = _http(
            cport, "/v1/reveal", _reveal_body(rid, APP_ORIGIN), method="POST", token=token
        )
        assert status == 200

        # ... but a different origin is still refused
        status, _ = _http(
            cport, "/v1/reveal", _reveal_body(rid, "app:com.evil.clone"), method="POST", token=token
        )
        assert status == 403
    finally:
        rt.stop()


def test_empty_origin_is_refused():
    rt, rid, _ = _build()
    try:
        token = control.load_token()
        status, body = _http(
            rt.control.port,
            "/v1/reveal",
            _reveal_body(rid, "", approve=True),
            method="POST",
            token=token,
        )
        assert status == 400, f"empty origin was accepted: {status} {body}"
        assert "secret" not in body
    finally:
        rt.stop()


def test_reveal_is_audited_without_the_secret():
    rt, rid, _ = _build()
    try:
        token = control.load_token()
        _http(
            rt.control.port,
            "/v1/reveal",
            _reveal_body(rid, APP_ORIGIN, approve=True),
            method="POST",
            token=token,
        )
        status, body = _http(rt.control.port, "/v1/audit?limit=100", token=token)
        assert status == 200
        blob = json.dumps(body)
        assert SECRET not in blob
        assert PASS not in blob
        events = [e.get("event") for e in body.get("audit", [])]
        assert "reveal" in events
    finally:
        rt.stop()


def test_control_port_can_be_pinned():
    tmp = tempfile.mkdtemp()
    os.environ["DIGITAL_KEYS_RUNTIME_DIR"] = os.path.join(tmp, "run")
    vpath = os.path.join(tmp, "vault.json")
    Vault.create(vpath, PASS)
    cfg = BrokerConfig(vault_path=vpath, unlock_fn=lambda: PASS, allow_private_for_custom=False)
    rt = BrokerRuntime(cfg, lambda: PASS, port=0, control_transport="tcp", control_port=8799).start()
    try:
        assert rt.control.port == 8799
    finally:
        rt.stop()
