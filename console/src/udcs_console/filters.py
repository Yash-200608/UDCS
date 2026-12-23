"""Jinja filters for the console templates: `{{ ts | age }}`, `{{ n_bytes | gib }}` and the
presentation helpers of viewmodels.py (`pill`, `level_pill`, `wclass`).

Filters, not context functions, so every template renders with any context (the CSP lint
renders each template with a generic one). `age` reads `now` from the page context; a
page that does not pass `now` gets an empty string rather than a wrong age.
"""

from __future__ import annotations

import jinja2

from udcs_console.routes.nodes import age_text, gib
from udcs_console.viewmodels import level_pill, pill_for, width_class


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
    env.filters["pill"] = pill_for  # a node, job or group state -> Pill(css, icon, label)
    env.filters["level_pill"] = level_pill
    env.filters["wclass"] = width_class  # a percentage -> "w-N" (CSP-safe width)
