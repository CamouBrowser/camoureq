"""Raises camoureq's version for a release of new fingerprints, when that is all the release would bring.

    python scripts/next_version.py

fingerprints.yml may publish by itself what changes only camoureq/fingerprints/ and the pinned browserforge.
Everything else is released by a person. So this compares the checkout with the newest version tag: if anything
else has changed since, or there is no release yet, it prints why on stderr and leaves the version alone.
Otherwise it writes the next version to camoureq/_version.py and prints it.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

VERSION_FILE = "camoureq/_version.py"
BROWSERFORGE = re.compile(r'"browserforge==[0-9.]+"')


def git(root: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(root), *args], check=True, stdout=subprocess.PIPE, text=True).stdout


def next_version(version: str) -> str:
    """The version with its last number raised: 0.1.0b1 becomes 0.1.0b2, and 0.1.0 becomes 0.1.1."""
    return re.sub(r"\d+$", lambda m: str(int(m.group()) + 1), version)


def not_fingerprints(root: Path, tag: str) -> list[str]:
    """The files changed since `tag` that are more than new fingerprints."""
    changed = git(root, "diff", "--name-only", "--no-renames", tag).splitlines()
    others = [f for f in changed if not f.startswith("camoureq/fingerprints/")]
    if "pyproject.toml" in others:
        before, now = git(root, "show", f"{tag}:pyproject.toml"), (root / "pyproject.toml").read_text()
        if BROWSERFORGE.sub("", before) == BROWSERFORGE.sub("", now):
            others.remove("pyproject.toml")
    return others


def main(root: Path) -> None:
    version = re.search(r'"(.+)"', (root / VERSION_FILE).read_text())
    assert version is not None
    tag = f"v{version[1]}"
    if not git(root, "tag", "--list", tag).strip():
        print(f"{tag} has not been released, so a person releases it", file=sys.stderr)
        return
    if others := not_fingerprints(root, tag):
        print(f"since {tag} more than fingerprints changed, so a person releases it: {', '.join(others)}",
              file=sys.stderr)
        return
    new = next_version(version[1])
    (root / VERSION_FILE).write_text(f'__version__ = "{new}"\n')
    print(new)


if __name__ == "__main__":
    main(Path(__file__).resolve().parent.parent)
