import re
import tomllib
from pathlib import Path

ALLOWED = {
    "fastapi",
    "uvicorn",
    "pydantic-settings",
    "jinja2",
    "python-multipart",
    "udcs-client",
    "udcs-shared",
}


def test_packages_import_and_dependencies_are_limited():
    import udcs_console
    import udcs_portal
    import udcs_web_common

    assert all(m.__doc__ for m in (udcs_web_common, udcs_portal, udcs_console))

    pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
    deps = tomllib.loads(pyproject.read_text(encoding="utf-8"))["project"]["dependencies"]
    names = {re.split(r"[\[<>=!~ ;]", d, maxsplit=1)[0].lower().replace("_", "-") for d in deps}
    assert names <= ALLOWED
