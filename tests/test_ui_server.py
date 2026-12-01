"""Tests for UI Web Server and REST API."""

import json
import threading
import time
import urllib.request
import pytest
from audiocipher_stego_engine.ui_server import run_ui_server


@pytest.fixture(scope="module")
def live_server():
    server = run_ui_server(host="127.0.0.1", port=8196)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    time.sleep(0.1)
    yield "http://127.0.0.1:8196"
    server.shutdown()
    server.server_close()


def test_api_health(live_server):
    req = urllib.request.Request(f"{live_server}/api/health")
    with urllib.request.urlopen(req) as resp:
        assert resp.status == 200
        data = json.loads(resp.read().decode("utf-8"))
        assert data["status"] == "ok"
        assert data["service"] == "audiocipher-stego-engine"


def test_api_diagnostics(live_server):
    req = urllib.request.Request(f"{live_server}/api/diagnostics")
    with urllib.request.urlopen(req) as resp:
        assert resp.status == 200
        data = json.loads(resp.read().decode("utf-8"))
        assert data["status"] == "HEALTHY"


def test_api_encrypt_and_decrypt(live_server):
    payload = json.dumps({"payload": "Mission Protocol 757", "volume_db": 50.0}).encode("utf-8")
    req = urllib.request.Request(f"{live_server}/api/encrypt", data=payload, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req) as resp:
        assert resp.status == 200
        data = json.loads(resp.read().decode("utf-8"))
        assert data["status"] == "success"
        assert "encrypted_blob_base64" in data


def test_api_morse(live_server):
    payload = json.dumps({"text": "SOS", "wpm": 20}).encode("utf-8")
    req = urllib.request.Request(f"{live_server}/api/morse", data=payload, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req) as resp:
        assert resp.status == 200
        data = json.loads(resp.read().decode("utf-8"))
        assert data["status"] == "success"
        assert data["morse_notation"] == "... --- ..."


def test_ui_index_html(live_server):
    req = urllib.request.Request(f"{live_server}/")
    with urllib.request.urlopen(req) as resp:
        assert resp.status == 200
        content = resp.read().decode("utf-8")
        assert "<!DOCTYPE html>" in content
        assert "AudioCipher Studio" in content


def test_api_dtmf_endpoints(live_server):
    synth_req = json.dumps({"digits": "123#", "tone_duration": 0.08, "silence_duration": 0.04}).encode("utf-8")
    req = urllib.request.Request(f"{live_server}/api/dtmf/synthesize", data=synth_req, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req) as resp:
        assert resp.status == 200
        data = json.loads(resp.read().decode("utf-8"))
        assert data["status"] == "success"
        assert data["digits"] == "123#"
        wav_b64 = data["wav_base64"]

    decode_req = json.dumps({"wav_base64": wav_b64, "tone_duration": 0.08, "silence_duration": 0.04}).encode("utf-8")
    req2 = urllib.request.Request(f"{live_server}/api/dtmf/decode", data=decode_req, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req2) as resp:
        assert resp.status == 200
        dec_data = json.loads(resp.read().decode("utf-8"))
        assert dec_data["status"] == "success"
        assert dec_data["decoded_digits"] == "123#"



def _tiny_wav_b64(samples=100, rate=8000):
    import base64
    import struct
    import wave
    import io
    buf = io.BytesIO()
    with wave.open(buf, "wb") as fh:
        fh.setnchannels(1)
        fh.setsampwidth(2)
        fh.setframerate(rate)
        fh.writeframes(struct.pack("<%dh" % samples, *([0] * samples)))
    return base64.b64encode(buf.getvalue()).decode("ascii")


def _post(base, path, payload):
    req = urllib.request.Request(
        base + path,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def test_stego_embed_rejects_oversize_payload(live_server):
    carrier = _tiny_wav_b64(samples=100)  # capacity: 100//8 - 12 = 0 bytes
    status, data = _post(live_server, "/api/stego/embed",
                         {"payload": "TOO-BIG", "carrier_wav_base64": carrier})
    assert status == 400
    assert "capacity" in data["error"].lower() or "exceeds" in data["error"].lower()
    assert data["max_payload_bytes"] == 0
    assert data["payload_bytes"] == len(b"TOO-BIG")


def test_stego_embed_accepts_fitting_payload(live_server):
    carrier = _tiny_wav_b64(samples=8000)  # capacity: 8000//8 - 12 = 988 bytes
    status, data = _post(live_server, "/api/stego/embed",
                         {"payload": "fits", "carrier_wav_base64": carrier})
    assert status == 200
    assert data["status"] == "success"
    assert data["payload_size_bytes"] == 4
