"""Jinja filters for the console templates: `{{ ts | age }}` and `{{ n_bytes | gib }}`.

Filters, not context functions, so every template renders with any context (the CSP lint
renders each template with a generic one). `age` reads `now` from the page context; a
page that does not pass `now` gets an empty string rather than a wrong age.
"""

from __future__ import annotations

import jinja2

from udcs_console.routes.nodes import age_text, gib


@jinja2.pass_context
def _age(context: jinja2.runtime.Context, value: object) -> str:
    now = context.get("now")
    if now is None:
        return ""
    return age_text(str(value) if value else None, now)  # None -> "never"


def _gib(value: object) -> str:
    try:
        return gib(int(value) if value not in (None, "") else None)  # None -> "unknown"
    except (TypeError, ValueError):
        return "unknown"


def install(env: jinja2.Environment) -> None:
    env.filters["age"] = _age
    env.filters["gib"] = _gib
