"""Tests for Shareable Studio Mode Links (v2.8.0).

Pins the ?mode= contract between the copy control, the one-shot applier, the
mode allowlist, the real mode buttons/panels in public/index.html, plus the
2.8.0 release version pins.
"""

from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
HTML = (REPO / "public" / "index.html").read_text()


def test_share_button_present():
    assert 'id="btn-share-mode"' in HTML
    assert 'aria-label="Copy shareable studio mode link"' in HTML
    assert "onclick=\"copyModeLink()\"" in HTML


def test_oneshot_applier():
    assert "function applyModeFromURL()" in HTML
    assert "function copyModeLink()" in HTML
    assert "__modeLinkConsumed" in HTML
    assert "applyModeFromURL();" in HTML


def test_mode_allowlisted_not_freeform():
    assert "STUDIO_MODES.includes(m)" in HTML
    assert "encodeURIComponent(" in HTML


def test_serialized_modes_map_to_real_controls():
    for mode in ("encrypt", "stego", "steganalysis", "dtmf", "morse", "modem"):
        assert f"switchMode('{mode}'" in HTML, f"missing mode {mode}"
        assert f'id="panel-{mode}"' in HTML, f"missing panel {mode}"


def test_no_innerhtml_sinks():
    # The studio renders exclusively via textContent/value/switchMode.
    assert HTML.count("innerHTML") == 0


def test_version_pinned():
    assert '"version": "2.8.0"' in (REPO / "package.json").read_text()
    assert "AudioCipher Stego Studio v2.8.0" in HTML
