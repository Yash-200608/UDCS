"""Where the server MSI puts things (design: "Payload and layout")."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Layout:
    program: Path  # C:\Program Files\UDCS\Server (admin-writable only)
    data: Path  # C:\ProgramData\UDCS\Server

    @classmethod
    def default(cls) -> Layout:
        program_files = os.environ.get("ProgramW6432") or os.environ.get(
            "ProgramFiles", r"C:\Program Files"
        )
        program_data = os.environ.get("ProgramData", r"C:\ProgramData")
        return cls(Path(program_files) / "UDCS" / "Server", Path(program_data) / "UDCS" / "Server")

    @property
    def config(self) -> Path:
        return self.data / "config"

    @property
    def data_dir(self) -> Path:
        return self.data / "data"

    @property
    def database(self) -> Path:
        return self.data_dir / "udcs.db"

    @property
    def blobs(self) -> Path:
        return self.data_dir / "blobs"

    @property
    def tls(self) -> Path:
        return self.data / "tls"

    @property
    def logs(self) -> Path:
        return self.data / "logs"

    @property
    def tmp_portal(self) -> Path:
        return self.data / "tmp" / "portal"

    @property
    def setup_code(self) -> Path:
        return self.data / "setup-code.txt"

    @property
    def setup_hash(self) -> Path:
        return self.config / "setup-code.sha256"

    @property
    def ca_thumbprint_file(self) -> Path:
        """Thumbprint of the CA this installer imported into the machine Root store, so
        uninstall and renew-tls remove exactly that one and nothing else."""
        return self.config / "installed-ca.thumbprint"

    def env_file(self, service: str) -> Path:
        return self.config / f"{service}.env"

    @property
    def start_menu(self) -> Path:
        r"""All users' Start menu folder (ProgramData\Microsoft\...), next to our data."""
        return (
            self.data.parents[1]
            / "Microsoft"
            / "Windows"
            / "Start Menu"
            / "Programs"
            / ("UDCS Server")
        )

    @property
    def python(self) -> Path:
        return self.program / "python" / "python.exe"
