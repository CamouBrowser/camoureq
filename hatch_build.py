"""Builds the Go transport into the wheel, which makes the wheel specific to this platform."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Any

from hatchling.builders.hooks.plugin.interface import BuildHookInterface

# The oldest macOS the Go release in native/go.mod runs on. The library is linked for it and the wheel
# tagged with it, so pip offers the wheel to every Mac the library can load on.
MACOS_TARGET = "12.0"

# The wheel platform of each library scripts/build_native.sh builds, by the GOOS-GOARCH in its file
# name: the tag describes what was compiled, whatever the Python running the build was built for. A
# Linux tag here names only the machine; a release wheel gets its manylinux tag from auditwheel, which
# reads the glibc versions the library needs.
PLATFORMS = {
    "linux-amd64": "linux_x86_64",
    "linux-arm64": "linux_aarch64",
    "darwin-amd64": f"macosx_{MACOS_TARGET.replace('.', '_')}_x86_64",
    "darwin-arm64": f"macosx_{MACOS_TARGET.replace('.', '_')}_arm64",
}


class NativeBuildHook(BuildHookInterface):  # type: ignore[type-arg]
    def initialize(self, version: str, build_data: dict[str, Any]) -> None:
        if self.target_name != "wheel":
            return
        script = Path(self.root) / "scripts" / "build_native.sh"
        env = {**os.environ, "MACOSX_DEPLOYMENT_TARGET": MACOS_TARGET}
        # Only the path it prints is captured: the compiler's errors go to the build's output.
        built = subprocess.run([str(script)], check=True, stdout=subprocess.PIPE, text=True, env=env)
        lib = Path(built.stdout.strip())
        build_data["pure_python"] = False
        # The library is loaded with ctypes, not imported, so one wheel serves every Python 3.
        build_data["tag"] = f"py3-none-{PLATFORMS[lib.stem.removeprefix('libcamoureq-')]}"
        build_data["force_include"][str(lib)] = f"camoureq/_transport/lib/{lib.name}"
