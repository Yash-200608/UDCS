"""The new-project form: raw fields to a `ProjectSpec`, with the CLI's own rules.

Nothing here invents a rule. Field validation is the spec module's models; the
cross-field checks run by writing the rendered file to a scratch directory and loading it
with `load_spec`, exactly as `udcs check` would. Environment and dataset approval and the
lock comparison use the same wording as `udcs_client.check` and `environment_problems`.
"""

from __future__ import annotations

import re
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from udcs_client.api import Api
from udcs_client.spec import (
    SPEC_FILENAME,
    ProjectSpec,
    SpecError,
    _describe,
    load_spec,
    render_spec,
)
from udcs_shared.packages import PackageManifest, environment_problems
from udcs_web_common.viewmodels.format import clean_text

DATASET_ROWS = 5
FIELD_MAX = 4000  # one text area; the spec itself caps lists far lower
DEFAULT_INCLUDE = "**/*.py"
RESOURCE_CLASSES = ("cpu", "memory", "disk", "gpu")
_DIGEST = re.compile(r"^[0-9a-f]{64}$")

ENV_NOT_APPROVED = (
    "environment.digest is not an approved environment on this deployment (see `udcs env list`)"
)


def dataset_not_approved(name: str) -> str:
    return (
        f"dataset {name!r} is not an approved dataset on this deployment (see `udcs dataset list`)"
    )


def lines(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines() if line.strip()]


def default_values() -> dict[str, Any]:
    return {
        "name": "",
        "version": "0.1.0",
        "python": "3.12",
        "script": "main.py",
        "args": "",
        "resource_class": "cpu",
        "environment": "",
        "requirements": "",
        "datasets": [{"digest": "", "name": ""} for _ in range(DATASET_ROWS)],
        "include": DEFAULT_INCLUDE,
        "allow_flagged": "",
    }


def values_from_form(form: Mapping[str, str]) -> dict[str, Any]:
    """The submitted fields, bounded, as the form shows them again."""

    def text(key: str, default: str = "") -> str:
        return str(form.get(key, default))[:FIELD_MAX]

    return {
        "name": text("name")[:200],
        "version": text("version")[:200],
        "python": text("python", "3.12")[:16],
        "script": text("script")[:400],
        "args": text("args"),
        "resource_class": text("resource_class", "cpu")[:16],
        "environment": text("environment")[:100],
        "requirements": text("requirements"),
        "datasets": [
            {"digest": text(f"dataset_{i}")[:100], "name": text(f"dataset_name_{i}")[:200]}
            for i in range(DATASET_ROWS)
        ],
        "include": text("include"),
        "allow_flagged": text("allow_flagged"),
    }


def _spec_data(values: dict[str, Any]) -> tuple[dict[str, Any], dict[int, int]]:
    datasets, rows = [], {}
    for row, item in enumerate(values["datasets"]):
        if item["digest"].strip() or item["name"].strip():
            rows[len(datasets)] = row
            datasets.append({"name": item["name"].strip(), "digest": item["digest"].strip()})
    data: dict[str, Any] = {
        "project": {
            "name": values["name"].strip(),
            "version": values["version"].strip(),
            "python": values["python"].strip(),
            "resource_class": values["resource_class"].strip(),
        },
        "entry": {"script": values["script"].strip(), "args": lines(values["args"])},
        "environment": {"requirements": lines(values["requirements"])},
        "datasets": datasets,
        "files": {
            "include": lines(values["include"]),
            "allow_flagged": lines(values["allow_flagged"]),
        },
    }
    if values["environment"].strip():
        data["environment"]["digest"] = values["environment"].strip()
    return data, rows


_FIELDS = {
    "project.name": "name",
    "project.version": "version",
    "project.python": "python",
    "project.resource_class": "resource_class",
    "entry.script": "script",
    "entry.args": "args",
    "environment.digest": "environment",
    "environment.requirements": "requirements",
    "files.include": "include",
    "files.allow_flagged": "allow_flagged",
}


def _field_for(loc: tuple[Any, ...], rows: dict[int, int]) -> str | None:
    parts = [str(p) for p in loc]
    if parts and parts[0] == "datasets" and len(parts) >= 3 and parts[1].isdigit():
        row = rows.get(int(parts[1]))
        if row is None:
            return None
        return f"dataset_{row}" if parts[2] == "digest" else f"dataset_name_{row}"
    for size in (2, 1):
        key = ".".join(parts[:size])
        if key in _FIELDS:
            return _FIELDS[key]
    return None


@dataclass
class Dependency:
    requirement: str
    present: bool
    note: str  # the shared check's wording


@dataclass
class Dependencies:
    environment: str  # "name version"
    python: str
    lock: list[str]
    requirements: list[Dependency]
    datasets: list[str]


@dataclass
class Outcome:
    spec: ProjectSpec | None = None
    text: str = ""
    errors: dict[str, str] = field(default_factory=dict)
    summary: list[str] = field(default_factory=list)
    dependencies: Dependencies | None = None

    @property
    def ok(self) -> bool:
        return self.spec is not None and not self.summary


def _add(outcome: Outcome, key: str | None, problem: str) -> None:
    outcome.summary.append(clean_text(problem, 400))
    if key and key not in outcome.errors:
        outcome.errors[key] = clean_text(problem, 400)


def build(values: dict[str, Any], api: Api) -> Outcome:
    outcome = Outcome()
    data, rows = _spec_data(values)
    try:
        spec = ProjectSpec.model_validate(data)
    except ValidationError as exc:
        for error, problem in zip(exc.errors(), _describe(exc), strict=True):
            _add(outcome, _field_for(tuple(error["loc"]), rows), problem)
        return outcome
    text = render_spec(spec)
    with tempfile.TemporaryDirectory(prefix="udcs-spec-") as scratch:
        path = Path(scratch) / SPEC_FILENAME
        path.write_text(text, encoding="utf-8")
        try:
            loaded = load_spec(path)
        except SpecError as exc:
            for problem in exc.problems:
                key = "environment" if problem.startswith("environment.requirements") else None
                _add(outcome, key, problem)
            return outcome
    _check_online(outcome, loaded, rows, api)
    if outcome.summary:
        return outcome
    outcome.spec, outcome.text = loaded, render_spec(loaded)
    return outcome


def _check_online(outcome: Outcome, spec: ProjectSpec, rows: dict[int, int], api: Api) -> None:
    for index, dataset in enumerate(spec.datasets):
        row = api.package(dataset.digest)
        if row is None or row.get("kind") != "dataset" or not row.get("approved"):
            key = f"dataset_{rows.get(index, 0)}"
            _add(outcome, key, dataset_not_approved(dataset.name))
    digest = spec.environment.digest
    if not digest:
        outcome.dependencies = Dependencies("", spec.project.python, [], [], [])
        outcome.dependencies.datasets = [f"{d.name}" for d in spec.datasets]
        return
    env = api.package(digest)
    if env is None or env.get("kind") != "environment" or not env.get("approved"):
        _add(outcome, "environment", ENV_NOT_APPROVED)
        return
    env_manifest = PackageManifest.model_validate(env["manifest"])
    for problem in environment_problems(
        PackageManifest.model_construct(python=spec.project.python, requirements=[]), env_manifest
    ):
        _add(outcome, "python", problem)
    locked = {r.name: r.version for r in env_manifest.lock}
    checked: list[Dependency] = []
    for req in spec.requirement_models():
        single = PackageManifest.model_construct(python=env_manifest.python, requirements=[req])
        missing = environment_problems(single, env_manifest)
        if missing:
            note = missing[0]
            if locked.get(req.name) not in (None, req.version):
                note += f"; it provides {req.name}=={locked[req.name]}"
            checked.append(Dependency(f"{req.name}=={req.version}", False, note))
            _add(outcome, "requirements", f"environment: {note}")
        else:
            checked.append(Dependency(f"{req.name}=={req.version}", True, "in the environment"))
    outcome.dependencies = Dependencies(
        environment=f"{clean_text(env_manifest.name, 64)} {clean_text(env_manifest.version, 64)}",
        python=env_manifest.python,
        lock=[f"{r.name}=={r.version}" for r in env_manifest.lock][:200],
        requirements=checked,
        datasets=[d.name for d in spec.datasets],
    )
