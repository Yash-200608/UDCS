"""CSP lint: every template renders to markup the production CSP allows.

The CSP is `default-src 'self'; script-src 'self'; style-src 'self'`: an inline `style`
attribute, an inline `<script>`, an `on*=` handler or an `hx-on*` attribute would be
blocked in the browser (and would be a way in for injected markup). Rather than trust
review, this renders EVERY .html template of web_common, portal and console with a stub
context, then parses the output.
"""

from __future__ import annotations

import json
from html.parser import HTMLParser
from pathlib import Path

import jinja2
import pytest

import udcs_console
import udcs_portal
import udcs_web_common

COMMON = Path(udcs_web_common.__file__).resolve().parent / "templates"
PORTAL = Path(udcs_portal.__file__).resolve().parent / "templates"
CONSOLE = Path(udcs_console.__file__).resolve().parent / "templates"

# (dirs searched in order, directory whose templates are rendered)
SUITES = {
    "web_common": ([COMMON], COMMON),
    "portal": ([PORTAL, COMMON], PORTAL),
    "console": ([CONSOLE, COMMON], CONSOLE),
}

STUB_USER = {"id": "u1", "username": "ada", "display_name": "Ada Lovelace", "role": "admin"}


def _environment(dirs: list[Path]) -> jinja2.Environment:
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader([str(d) for d in dirs]),
        autoescape=True,
        trim_blocks=True,
        lstrip_blocks=True,
        undefined=jinja2.ChainableUndefined,
    )
    env.globals["asset_url"] = lambda name: f"/static/{name}"
    env.globals["app_name"] = "UDCS"
    return env


def _contexts() -> list[dict]:
    base = {"csrf": "tok", "request_id": "req-1"}
    return [
        {**base, "user": None},
        {
            **base,
            "user": STUB_USER,
            "error": "Something is wrong.",
            "username": "ada",
            "title": "Not found",
            "message": "That page doesn't exist.",
            "detail": "More detail.",
            "next": "/jobs",
        },
    ]


class Violations(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.found: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "script" and not any(k == "src" and v for k, v in attrs):
            self.found.append("<script> without src")
        for key, _ in attrs:
            name = key.lower()
            if name == "style":
                self.found.append(f"style attribute on <{tag}>")
            elif name.startswith("on"):
                self.found.append(f"{name} attribute on <{tag}>")
            elif name.startswith("hx-on"):
                self.found.append(f"{name} attribute on <{tag}>")
        if tag == "style":
            self.found.append("<style> element")


def violations(html: str) -> list[str]:
    parser = Violations()
    parser.feed(html)
    parser.close()
    return parser.found


def _all_templates() -> list[tuple[str, str]]:
    cases = []
    for suite, (_, root) in SUITES.items():
        assert root.is_dir(), root
        for path in sorted(root.rglob("*.html")):
            cases.append((suite, path.relative_to(root).as_posix()))
    return cases


def test_template_discovery_finds_the_three_suites():
    names = {f"{suite}:{name}" for suite, name in _all_templates()}
    assert {"web_common:base.html", "portal:signin.html", "console:refused.html"} <= names
    assert any(n.startswith("web_common:macros/") for n in names)


@pytest.mark.parametrize(("suite", "name"), _all_templates())
def test_rendered_pages_have_no_inline_style_script_or_handlers(suite: str, name: str):
    dirs, _ = SUITES[suite]
    env = _environment(dirs)
    if suite == "console":  # the console app registers these filters (W4)
        from udcs_console import filters

        filters.install(env)
    for context in _contexts():
        html = env.get_template(name).render(context)
        assert violations(html) == [], f"{suite}:{name}"


def test_macros_render_without_inline_style_script_or_handlers():
    """Macro files render to nothing on their own, so call every macro."""
    env = _environment([COMMON])
    source = """
    {% from "macros/icon.html" import icon %}
    {% from "macros/pill.html" import pill %}
    {% from "macros/field.html" import field %}
    {% from "macros/states.html" import empty_state, error_state %}
    {{ icon("home") }}{{ icon("copy", "Copy") }}
    {{ pill("ok", "Online", "circle-check") }}
    {{ field("username", "Username", "text", "ada", "Required.", "Your campus ID.", "username") }}
    {{ field("password", "Password", "password", "", none, none, "current-password") }}
    {{ empty_state("Nothing here", "Come back later.") }}
    {{ error_state("Can't load", "Try again.") }}
    """
    html = env.from_string(source).render()
    assert violations(html) == []
    assert "<svg" in html and 'aria-invalid="true"' in html


class _Meta(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.htmx: str | None = None
        self.scripts: list[dict[str, str | None]] = []
        self.body: dict[str, str | None] = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        if tag == "meta" and values.get("name") == "htmx-config":
            self.htmx = values.get("content")
        elif tag == "script":
            self.scripts.append(values)
        elif tag == "body":
            self.body = values


def _base_page() -> _Meta:
    env = _environment([COMMON])
    html = env.get_template("base.html").render({"csrf": "t0k<en>'\"", "user": None})
    parser = _Meta()
    parser.feed(html)
    return parser


def test_htmx_config_is_locked_down():
    parser = _base_page()
    assert parser.htmx is not None
    assert json.loads(parser.htmx) == {
        "allowEval": False,
        "allowScriptTags": False,
        "includeIndicatorStyles": False,
        "historyCacheSize": 0,
        "selfRequestsOnly": True,
    }


def test_scripts_are_external_and_deferred_and_csrf_header_is_json_escaped():
    parser = _base_page()
    assert len(parser.scripts) == 2
    assert all(s.get("src") and "defer" in s for s in parser.scripts)
    headers = json.loads(parser.body["hx-headers"] or "")
    assert headers == {"X-CSRF-Token": "t0k<en>'\""}
