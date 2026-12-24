#!/usr/bin/env python3
"""Offline checks for the sealed per-operator LLM token and Prompt transcript.

Uses a temporary SQLite file and a Flask test client. Does not read the live
auth database or any secret tier.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "auth-api"))

os.environ["SPOTTER_AUTH_DB"] = tempfile.mkdtemp(prefix="spotter-opstate-") + "/auth.db"
os.environ["SPOTTER_OPERATOR_STATE_KEY"] = "a" * 64


def _ok(name: str) -> None:
    print(f"  ok    {name}")


def _db():
    import spotter_auth_db as auth

    conn = auth.connect()
    auth.add_user(conn, "ada", "password1", is_admin=True)
    auth.add_user(conn, "bob", "password1", is_admin=False)

    assert auth.state_configured()
    blob = auth.seal(b"sk-test-value")
    assert auth.open_sealed(blob) == b"sk-test-value"
    assert blob != b"sk-test-value"
    flipped = bytearray(blob)
    flipped[-1] ^= 0x01
    try:
        auth.open_sealed(bytes(flipped))
        raise AssertionError("tampered blob opened")
    except auth.StateCorrupt:
        pass
    _ok("seal round-trips and a flipped byte does not open")

    other = os.environ["SPOTTER_OPERATOR_STATE_KEY"]
    os.environ["SPOTTER_OPERATOR_STATE_KEY"] = "b" * 64
    try:
        auth.open_sealed(blob)
        raise AssertionError("foreign key opened the blob")
    except auth.StateCorrupt:
        pass
    finally:
        os.environ["SPOTTER_OPERATOR_STATE_KEY"] = other
    _ok("a different wrapping key does not open the blob")

    os.environ.pop("SPOTTER_OPERATOR_STATE_KEY", None)
    assert not auth.state_configured()
    try:
        auth.seal(b"x")
        raise AssertionError("sealed without a wrapping key")
    except auth.StateKeyMissing:
        pass
    os.environ["SPOTTER_OPERATOR_STATE_KEY"] = other
    _ok("missing wrapping key refuses to store plaintext")

    auth.set_llm_key(conn, "ada", "sk-test-value")
    assert auth.get_llm_key(conn, "ada") == "sk-test-value"
    assert auth.get_llm_key(conn, "bob") == ""
    raw = conn.execute(
        "SELECT ciphertext FROM operator_llm_keys WHERE username = 'ada'"
    ).fetchone()["ciphertext"]
    assert b"sk-test-value" not in bytes(raw)
    auth.set_llm_key(conn, "ada", "  ")
    assert auth.get_llm_key(conn, "ada") == ""
    try:
        auth.set_llm_key(conn, "ada", "sk\nline")
        raise AssertionError("newline key was stored")
    except ValueError:
        pass
    _ok("token is per operator, absent from the ciphertext, and rejected with a newline")

    payload = {
        "chatHistory": [{"role": "user", "content": "who is tier 0"}],
        "chatLog": [{"role": "tool", "name": "list_targets", "args": {}, "result": {"count": 1}, "outcome": "1 result(s)"}],
        "ignore": "no",
    }
    auth.set_transcript(conn, "ada", "OP-ONE", payload)
    got = auth.get_transcript(conn, "ada", "OP-ONE")
    assert got["chatHistory"][0]["content"] == "who is tier 0"
    assert "ignore" not in got
    assert auth.get_transcript(conn, "bob", "OP-ONE") is None
    assert auth.get_transcript(conn, "ada", "OP-TWO") is None
    try:
        auth.set_transcript(conn, "ada", "../x", payload)
        raise AssertionError("path-like campaign id was stored")
    except ValueError:
        pass
    auth.set_transcript(conn, "ada", "OP-ONE", None)
    assert auth.get_transcript(conn, "ada", "OP-ONE") is None
    _ok("transcript is per operator and campaign, and a bad id is refused")

    huge = {"chatHistory": [{"role": "user", "content": "z" * 200000}] * 20, "chatLog": []}
    try:
        auth.clean_transcript(huge)
        raise AssertionError("oversize transcript was accepted")
    except auth.StateTooLarge:
        pass
    _ok("oversize transcript is refused")

    auth.set_llm_key(conn, "ada", "sk-test-value")
    auth.set_transcript(conn, "ada", "OP-ONE", payload)
    auth.add_user(conn, "eve", "password1", is_admin=True)
    auth.delete_user(conn, "ada")
    left = conn.execute("SELECT COUNT(*) AS n FROM operator_llm_keys").fetchone()["n"]
    left += conn.execute("SELECT COUNT(*) AS n FROM operator_transcripts").fetchone()["n"]
    assert left == 0
    _ok("deleting the operator deletes the token and the transcript")
    return auth


def _http(auth) -> None:
    try:
        import app as authapp
    except ImportError as exc:
        print(f"  skip  http ({exc})")
        return
    conn = auth.connect()
    token = auth.create_session(conn, "bob")
    client = authapp.app.test_client()
    client.set_cookie("spotter_session", token)

    empty = client.get("/auth/operator-state")
    assert empty.status_code == 200, empty.get_data(as_text=True)
    assert empty.get_json()["llm_key"] == ""
    assert empty.headers["Cache-Control"] == "no-store"

    bare = authapp.app.test_client()
    assert bare.get("/auth/operator-state").status_code == 401
    _ok("unauthenticated read is refused")

    saved = client.put("/auth/operator-state", json={
        "username": "ada",
        "llm_key": "sk-bob-only",
        "campaign_id": "OP-ONE",
        "transcript": {"chatHistory": [{"role": "user", "content": "bob's notes"}], "chatLog": []},
    })
    assert saved.status_code == 200, saved.get_data(as_text=True)
    assert auth.get_llm_key(conn, "bob") == "sk-bob-only"
    assert auth.get_llm_key(conn, "ada") == ""
    assert auth.get_transcript(conn, "ada", "OP-ONE") is None
    loaded = client.get("/auth/operator-state?campaign_id=OP-ONE").get_json()
    assert loaded["llm_key"] == "sk-bob-only"
    assert loaded["transcript"]["chatHistory"][0]["content"] == "bob's notes"
    _ok("the session owner is stored, and a username in the body is ignored")

    cleared = client.put("/auth/operator-state", json={"llm_key": ""})
    assert cleared.status_code == 200
    assert client.get("/auth/operator-state").get_json()["llm_key"] == ""
    _ok("an empty token deletes the stored key")


def main() -> None:
    auth = _db()
    _http(auth)
    print("smoke_operator_state: pass")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"smoke_operator_state: FAIL {exc}")
        raise
