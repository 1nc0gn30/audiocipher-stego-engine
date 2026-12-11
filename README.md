<div align="center">
  <img src="assets/hero-banner.svg" alt="AudioCipher Stego Studio v2.6.0 Banner" width="100%" />
</div>

<div align="center">

# AudioCipher Stego Studio

Audio-keyed encryption, 16-bit PCM WAV steganography, steganalysis, Morse and DTMF codecs, and an audible/ultrasonic BFSK modem with zero external Python runtime dependencies.

[![Version](https://img.shields.io/badge/version-2.6.0-blue?style=flat-square)](https://github.com/1nc0gn30/audiocipher-stego-engine)
[![License](https://img.shields.io/badge/license-MIT-green?style=flat-square)](LICENSE)
[![Python](https://img.shields.io/badge/python-%3E%3D3.9-yellow?style=flat-square)](pyproject.toml)
[![Dependencies](https://img.shields.io/badge/dependencies-zero-lightgrey?style=flat-square)](pyproject.toml)

</div>

| Version | Loopback daemon | REST paths | MCP tools |
| :--- | :--- | :--- | :--- |
| `2.6.0` | `http://127.0.0.1:8096` | `12` (`/health` + `/api/*`) | `9` over stdio (`2024-11-05`) |

- **Repositories:** `https://github.com/1nc0gn30/audiocipher-stego-engine` · `https://github.com/NullAITech/audiocipher-stego-engine`
- **Zoth Studio v2 Dossier:** `https://zoth.nullai.tech/tools/audiocipher-stego-engine`
- **Local Workstation:** `http://127.0.0.1:8096`
- **Author:** Neal Frazier Tech (`@1nc0gn30`) · NullAI Platform (`https://nullai.tech`)
- **License:** MIT (100% free and open-source; zero paywalls)

---

## 30-Second Quickstart

```bash
git clone https://github.com/1nc0gn30/audiocipher-stego-engine.git
cd audiocipher-stego-engine

# Start the local web server on 127.0.0.1:8096
python3 server.py --host 127.0.0.1 --port 8096
# or via unified ZothOS CLI:
audiocipher-stego-engine serve --port 8096
```

Verify the server from another terminal:

```bash
curl -s http://127.0.0.1:8096/health
curl -s http://127.0.0.1:8096/api/diagnostics
```

```mermaid
flowchart LR
    UI["public/index.html<br/>dual-theme WebAudio workstation"] -->|HTTP loopback| SRV["ui_server.py<br/>127.0.0.1:8096"]
    CLI["cli.py<br/>audiocipher / audio-stego"] --> SRV
    BIN["bin/audiocipher-stego-engine<br/>ZothOS wrapper"] --> CLI
    SRV --> CR["crypto_core.py<br/>v2 PBKDF2 + Encrypt-then-MAC"]
    SRV --> ST["stego_engine.py + wav_codec.py<br/>LSB / parity WAV stego"]
    SRV --> AN["steganalysis.py<br/>PoV chi-square + HF scan"]
    SRV --> SP["spectrogram.py<br/>Morse + DTMF Goertzel"]
    SRV --> MO["acoustic_modem.py<br/>audible / ultrasonic BFSK"]
    MCP["mcp_server.py<br/>Model Context Protocol stdio"] --> CR
    MCP --> ST
    MCP --> SP
```

---

## What It Does

AudioCipher Stego Studio implements acoustic cryptography and waveform signal processing in Python 3.9+ standard-library modules and a dual-theme, zero-egress WebAudio/Canvas workstation (`public/index.html`) that dispatches to the live loopback daemon (`127.0.0.1:8096`) when reachable and falls back to wire-compatible in-browser execution offline. The Web UI follows Google Material 3 influenced theming.

- **Audio-Keyed Encryption (`src/audiocipher_stego_engine/crypto_core.py`)**: Derives a 256-bit master key via PBKDF2-HMAC-SHA256 (`200,000` iterations) from a 16-bit PCM WAV waveform plus a finite `volume_db` modifier, then derives independent domain-separated `enc_key` (`HMAC-SHA256(master, "audiocipher-enc-v2")`) and `mac_key` (`HMAC-SHA256(master, "audiocipher-mac-v2")`) subkeys under versioned `AC2\x02` Encrypt-then-MAC framing (retains backward-compatible decryption for legacy v1 ciphertexts).
- **16-bit PCM WAV Steganography (`src/audiocipher_stego_engine/stego_engine.py`, `src/audiocipher_stego_engine/wav_codec.py`)**: Embeds and extracts binary payloads in 16-bit PCM WAV sample LSBs (`STEG` + little-endian uint32 length + CRC-32) and parity blocks (`PARI`), with `MAX_WAV_FRAMES = 4,800,000` header-bomb protection.
- **Forensic Statistical Steganalysis (`src/audiocipher_stego_engine/steganalysis.py`)**: Pairs-of-Values (PoV) chi-square testing, LSB entropy anomaly inspection, and ultrasonic energy ratio analysis on 16-bit PCM WAV carriers.
- **Morse & DTMF Codecs (`src/audiocipher_stego_engine/spectrogram.py`)**: ITU Morse WAV synthesis at configurable frequency and WPM, plus dual-tone multi-frequency (DTMF) synthesis and Goertzel frequency decoding.
- **Acoustic BFSK Modem (`src/audiocipher_stego_engine/acoustic_modem.py`)**: Framed binary payloads over audible (1200/2200 Hz) or ultrasonic (18.5/20.0 kHz) continuous-phase BFSK with `0x55` preamble, `0x7E` frame sync delimiter, 2-byte big-endian length header, and CRC-16-CCITT verification.
- **Loopback Daemon (`src/audiocipher_stego_engine/ui_server.py`, `server.py`)**: Strict loopback `Host` and `Origin` allowlists (blocks DNS rebinding and port-suffix domain spoofs with `403 JSON` and `Vary: Origin`), security headers (`X-Frame-Options`, `Content-Security-Policy: frame-ancestors`, `X-Content-Type-Options`, `Referrer-Policy`), `MAX_BODY_BYTES = 1,572,864` (`413 JSON`), `HEAD` support, symlink/traversal rejection (`403 JSON`), and centralized `400`/`422` JSON validation.

---

## CLI & API

### CLI Subcommands (`audiocipher` / `audio-stego` / `audiocipher-stego-engine`)

| Command | Purpose |
| :--- | :--- |
| `audiocipher-stego-engine --help` | Print help |
| `audiocipher-stego-engine --version` | Print version (`2.6.0`) |
| `audiocipher-stego-engine --status --json` | Print service status payload |
| `audiocipher-stego-engine doctor` | Run system diagnostics |
| `audiocipher-stego-engine test-self` | Run internal self-verification |
| `audiocipher encrypt secret.txt -k carrier.wav --volume 42.5 -o secret.enc` | Encrypt file with audio key + volume modifier |
| `audiocipher decrypt secret.enc -k carrier.wav --volume 42.5 -o recovered.txt` | Decrypt v2 or legacy v1 blob |
| `audiocipher embed secret.txt -o stego.wav` | Hide payload in WAV carrier |
| `audiocipher extract stego.wav -o extracted.txt` | Recover hidden payload |
| `audiocipher steganalysis stego.wav --json` | Run forensic steganalysis |
| `audiocipher morse "CQ DE ZOTH" --freq 800 --wpm 20 -o morse.wav` | Synthesize ITU Morse WAV |
| `audiocipher modem modulate "AIRGAP PACKET" --baud 300 --ultrasonic -o packet.wav` | Modulate BFSK packet |
| `audiocipher modem demodulate packet.wav --baud 300 --ultrasonic --json` | Demodulate BFSK packet |
| `audiocipher-stego-engine serve --host 127.0.0.1 --port 8096` | Start Web UI daemon |
| `audiocipher-stego-engine mcp` | Run Model Context Protocol stdio server |

Live `:8096` Braille telemetry TUI:

```bash
audiocipher-stego-engine-tui --status
audiocipher-stego-engine-tui --json
audiocipher-stego-engine-tui --watch
```

### REST API Endpoints (`http://127.0.0.1:8096`)

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` / `HEAD` | `/health` (`/api/health`) | Service health status, version (`2.6.0`), and uptime |
| `GET` / `HEAD` | `/api/diagnostics` | Runtime, v2 crypto parameters, body cap, and MCP tool count |
| `POST` | `/api/encrypt` | Encrypt payload with base64 audio key and `volume_db` (v2 key-separated) |
| `POST` | `/api/decrypt` | Authenticate and decrypt v2 or legacy v1 ciphertext blob |
| `POST` | `/api/stego/embed` | Embed payload (`STEG` + LE len + CRC-32) into PCM WAV carrier |
| `POST` | `/api/stego/extract` | Extract and verify hidden LSB payload from PCM WAV carrier |
| `POST` | `/api/steganalysis` | Run forensic PoV chi-square & HF steganalysis on a WAV carrier |
| `POST` | `/api/morse` | Synthesize ITU Morse 16-bit PCM WAV audio from text |
| `POST` | `/api/dtmf/synthesize` | Synthesize DTMF keypad tones to 16-bit PCM WAV |
| `POST` | `/api/dtmf/decode` | Decode DTMF digits from WAV audio via Goertzel filter |
| `POST` | `/api/fsk-modulate` | Modulate payload over audible or ultrasonic BFSK WAV (`0x55/0x7E` + CRC-16) |
| `POST` | `/api/fsk-demodulate` | Demodulate BFSK WAV audio back into CRC-16 verified payload |

---

## Model Context Protocol

Exposed JSON-RPC 2.0 stdio tools via `audiocipher-stego-engine mcp` (`9` tools, protocol `2024-11-05`):

1. `audio_encrypt` — Encrypt text/base64 payload using an audio file key and `volume_db`.
2. `audio_decrypt` — Authenticate and decrypt an audio-keyed ciphertext blob (v2 & legacy v1).
3. `audio_stego_embed` — Hide a payload inside a 16-bit PCM WAV carrier (`STEG` + CRC-32).
4. `audio_stego_extract` — Recover an embedded payload from a WAV carrier.
5. `audio_morse_synthesize` — Generate ITU Morse notation and base64 WAV audio.
6. `audio_diagnostics` — Return platform, v2 crypto, and codec health telemetry.
7. `audio_steganalysis` — Run forensic PoV chi-square & HF steganalysis on WAV data.
8. `audio_modulate_fsk` — Modulate payload bytes into audible/ultrasonic BFSK WAV audio.
9. `audio_demodulate_fsk` — Demodulate BFSK WAV audio back into CRC-16 verified payload.

---

## Testing & Verification

```bash
PYTHONPATH=src python3 -m pytest -v tests
```

---

<details>
<summary>Repository tree</summary>

```
audiocipher-stego-engine/
├── assets/
│   └── hero-banner.svg                # README hero banner
├── bin/
│   ├── audiocipher-stego-engine       # Unified ZothOS CLI wrapper (/opt + ~/NullAITech)
│   ├── audiocipher-stego-engine-tui   # Live :8096 Unicode U+2800 Braille Telemetry TUI
│   └── audiocipher.js                 # Optional Node / Electron launcher
├── systemd/
│   └── audiocipher-stego-engine.service  # Loopback systemd unit (:8096)
├── src/audiocipher_stego_engine/
│   ├── crypto_core.py                 # v2 key-separated PBKDF2-HMAC-SHA256 cipher + v1 compat
│   ├── wav_codec.py                   # Pure-stdlib 16-bit PCM WAV codec (4.8M frame cap)
│   ├── stego_engine.py                # STEG+CRC32 LSB & parity-block WAV steganography
│   ├── steganalysis.py                # PoV chi-square & HF forensic steganalysis
│   ├── spectrogram.py                 # ITU Morse & DTMF Goertzel codec
│   ├── acoustic_modem.py              # Audible & ultrasonic BFSK modem (0x55/0x7E + CRC-16)
│   ├── ui_server.py                   # Loopback HTTP server on 127.0.0.1:8096
│   ├── mcp_server.py                  # JSON-RPC 2.0 stdio MCP server (9 tools)
│   └── cli.py                         # Command-line interface (audiocipher / audio-stego)
├── public/                            # Zero-egress dual-theme WebAudio workstation
├── server.py                          # Standalone loopback daemon entrypoint (:8096)
└── tests/                             # Pytest security, crypto, stego, modem, MCP & HTTP suites
```

</details>

---

## Support

This project is 100% free and open-access with zero paywalls or feature gates. Optional support:

- ☕ **Buy Us a Coffee (Stripe)**: [https://buy.stripe.com/3cIfZg27PdKo2D64Ocfw40X](https://buy.stripe.com/3cIfZg27PdKo2D64Ocfw40X)
- ◎ **Solana Tip Address**: `GG2eQbVh8ut1BK6j1A2tz7pSySdLpD38BgyEhGcxdXoK` (`solana:GG2eQbVh8ut1BK6j1A2tz7pSySdLpD38BgyEhGcxdXoK`)

## License

MIT License — Engineered by **Neal Frazier Tech** (`@1nc0gn30`) · **NullAI Platform** (`https://nullai.tech`).
