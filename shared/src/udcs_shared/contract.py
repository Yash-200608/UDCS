"""The base of the contracts a request body is validated against.

Pydantic builds an error, hundreds of bytes, for every bad value, so a body made of bad values
must fail early. Unknown members are refused here in one error. A list whose length the schema
does not tightly cap is annotated `FailFast()`, which stops at its first bad item. (A list's
`max_length` already stops early; a dict's does not.)
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, model_validator

_NAMED_UNKNOWN_MEMBERS = 16  # up to here each one is reported by name


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    @model_validator(mode="before")
    @classmethod
    def _few_unknown_members(cls, data: Any) -> Any:
        if isinstance(data, dict) and len(data) > len(cls.model_fields) + _NAMED_UNKNOWN_MEMBERS:
            raise ValueError(f"unknown members: {len(data)} given")
        return data
