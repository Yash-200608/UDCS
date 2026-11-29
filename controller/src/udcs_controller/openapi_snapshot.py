"""Canonical OpenAPI document of the controller, for the committed schema snapshot.

`docs/api/openapi.json` is generated from this and compared in a test, so a change to
the API surface (including a rename that would break the portal and console view-models)
shows up as a reviewed diff instead of a surprise.
"""

from __future__ import annotations

import json
import tempfile

from udcs_controller.config import Settings
from udcs_controller.main import create_app


def canonical_openapi() -> str:
    """The app's OpenAPI schema as canonical JSON: sorted keys, 2-space indent, final LF.

    The app is built on an in-memory database and a throwaway blob directory (BlobStore
    creates its root on construction), so nothing is written to the working tree and the
    result depends on the code only.
    """
    with tempfile.TemporaryDirectory(prefix="udcs-openapi-") as blob_dir:
        settings = Settings(database_url="sqlite://", blob_dir=blob_dir, log_json=False)
        app = create_app(settings)
        try:
            schema = app.openapi()
        finally:
            app.state.engine.dispose()
    return json.dumps(schema, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
