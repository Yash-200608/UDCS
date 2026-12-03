"""ui.js keeps a failed poll from freezing a live region (honesty rule H8)."""

from __future__ import annotations

from pathlib import Path

import udcs_web_common

UI_JS = (Path(udcs_web_common.__file__).parent / "static" / "ui.js").read_text(encoding="utf-8")


def test_ui_js_listens_for_poll_failures():
    assert "htmx:responseError" in UI_JS and "htmx:sendError" in UI_JS
    assert "data-poll" in UI_JS and "udcs:retry" in UI_JS and 'data-live", "stale"' in UI_JS


def test_ui_js_stays_csp_safe():
    assert "innerHTML" not in UI_JS and "eval(" not in UI_JS
    assert "new Function" not in UI_JS
