"""What fingerprints.yml may publish without a person (scripts/next_version.py)."""

import subprocess

import pytest

from scripts.next_version import main, next_version


@pytest.fixture
def repo(tmp_path):
    def git(*args):
        subprocess.run(["git", "-C", str(tmp_path), "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
                       check=True, stdout=subprocess.DEVNULL)
    (tmp_path / "camoureq" / "fingerprints").mkdir(parents=True)
    (tmp_path / "camoureq" / "_version.py").write_text('__version__ = "0.1.0b1"\n')
    (tmp_path / "camoureq" / "session.py").write_text("")
    (tmp_path / "pyproject.toml").write_text('dependencies = ["browserforge==2.1.1", "other==1.0"]\n')
    git("init", "-q")
    git("add", ".")
    git("commit", "-qm", "release")
    git("tag", "v0.1.0b1")
    return tmp_path


def version(repo):
    return (repo / "camoureq" / "_version.py").read_text().split('"')[1]


def commit_all(repo):
    for args in (["add", "."], ["-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "x"]):
        subprocess.run(["git", "-C", str(repo), *args], check=True)


def test_new_fingerprints_and_browserforge_get_the_next_version(repo, capsys):
    (repo / "camoureq" / "fingerprints" / "chrome-160.0.0.0.json").write_text("{}")
    (repo / "pyproject.toml").write_text('dependencies = ["browserforge==2.1.2", "other==1.0"]\n')
    commit_all(repo)
    main(repo)
    assert version(repo) == "0.1.0b2" == capsys.readouterr().out.strip()


@pytest.mark.parametrize(("file", "text"), [
    ("camoureq/session.py", "changed"),
    ("camoureq/new.py", ""),
    ("pyproject.toml", 'dependencies = ["browserforge==2.1.2", "other==2.0"]\n'),
])
def test_anything_else_since_the_release_waits_for_a_person(repo, capsys, file, text):
    (repo / "camoureq" / "fingerprints" / "chrome-160.0.0.0.json").write_text("{}")
    (repo / file).write_text(text)
    commit_all(repo)
    main(repo)
    out = capsys.readouterr()
    assert version(repo) == "0.1.0b1" and out.out == "" and file in out.err


def test_a_version_never_released_waits_for_a_person(repo, capsys):
    (repo / "camoureq" / "_version.py").write_text('__version__ = "0.2.0"\n')
    main(repo)
    assert version(repo) == "0.2.0" and capsys.readouterr().out == ""


@pytest.mark.parametrize(("old", "new"), [("0.1.0b1", "0.1.0b2"), ("0.1.0b9", "0.1.0b10"), ("0.1.9", "0.1.10")])
def test_the_last_number_is_raised(old, new):
    assert next_version(old) == new
