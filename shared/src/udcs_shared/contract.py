"""The bases of the models a request body is validated against.

Pydantic builds an error, hundreds of bytes, for every bad value, so a body made of bad values
must fail early:

- unknown members are refused here, in one error;
- every list in a request model is annotated `FailFast()`, which stops at its first bad item.
  `max_length` alone only stops a list that is too long: within it, lists in lists multiply.

Tests walk every route's body model for both rules.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, model_validator

_NAMED_UNKNOWN_MEMBERS = 16  # up to here each one is reported by name


class BoundedModel(BaseModel):
    """For the controller's own request bodies."""

    model_config = ConfigDict(extra="forbid")

    @model_validator(mode="before")
    @classmethod
    def _few_unknown_members(cls, data: Any) -> Any:
        if isinstance(data, dict) and len(data) > len(cls.model_fields) + _NAMED_UNKNOWN_MEMBERS:
            raise ValueError(f"unknown members: {len(data)} given")
        return data


class Contract(BoundedModel):
    """For what the controller and its clients share: also immutable."""

    model_config = ConfigDict(frozen=True)  # added to the base's configuration
