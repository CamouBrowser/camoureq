# Contributing

## Setup

Go (the version in `native/go.mod` or newer) and a C compiler are needed: installing camoureq builds
its Go transport into `camoureq/_transport/lib/`.

```
python -m venv .venv
.venv/bin/pip install -e '.[dev]'
.venv/bin/pytest
.venv/bin/ruff check
.venv/bin/mypy --strict camoureq
```

After changing `native/`, run `scripts/build_native.sh` to rebuild the library; after changing
`native/go.mod`, run `scripts/third_party_licenses.sh` and commit what it writes.

The tests are hermetic: the sites, the proxies (HTTP and SOCKS5) and CaptchaKraken
are local stand-ins in `tests/servers.py`, the TLS and HTTP/3 servers that record handshakes are
`tests/tlscatcher.py` and `tests/quiccatcher.py`, and nothing leaves the machine.

## The transport

`native/` is camoureq's Go transport, which began as a copy of httpcloak (see `NOTICE`), and
`native/third_party/` its QUIC stack (`quic-go`) and HTTP/2 client (`net`). All are camoureq's code now: change them as the product
needs, keep their licence files, and say in `NOTICE` what was copied from where.

## New browser versions

They come from real visitors. Every week fp-process publishes what each browser version sends, for every
version at least 5 devices on 2 networks were seen with. `.github/workflows/fingerprints.yml` reads that
with `scripts/learn_fingerprints.py`:

- a version newer than the ones in `camoureq/fingerprints/` is added: the newest recording of that browser,
  with everything in it that its visitors send differently;
- a version that is there is checked against what its visitors send;
- `camoureq/fingerprints/newest.json` names the version a session uses on each operating system.

It also moves `browserforge` to its newest release, runs CI on that on every platform and merges it. If
nothing else has changed since the last release (`scripts/next_version.py`), it publishes the next version.
It opens no browser.

When visitors send something no recording has, such as an extension nobody has the content of, the run fails
and names it. Then record that version once, by hand, on Linux:

```
.venv/bin/python scripts/capture_browsers.py chrome-159.0.8154.112
```

The script downloads the release from Google or Mozilla, opens a page on the catchers in `tests/` with a new
profile and writes `camoureq/fingerprints/<browser>-<version>.json`. It refuses a recording whose HTTP/2,
HTTP/3 or QUIC JA4 fingerprint is not the one browserforge recorded from most real devices on that version,
and prints both. `tests/test_fingerprint.py` must then pass unchanged. If the transport cannot reproduce the
recording, change the transport: do not loosen the test.

Chrome also lists the certificate authorities it trusts. A recording that lists one whose certificate is not
in `native/transport/trust_anchors.pem` fails `go test ./transport`: add it from Chromium's root store.

Never remove a version: CaptchaKraken's browsers may still earn clearances with it.

## Releasing

Publishing a GitHub release publishes camoureq to PyPI. A person does that for every change of code; new
fingerprints alone are released by `fingerprints.yml`.

1. Set the version in `camoureq/_version.py` in a pull request and merge it.
2. Publish a GitHub release on that commit whose tag is the version with a leading `v` (`v0.2.0`).
3. `.github/workflows/release.yml` builds the files, refuses to go on unless they are exactly that
   version's three wheels and sdist, and uploads them from the `pypi` environment. PyPI trusts that
   workflow in that environment (trusted publishing), so there is no token to keep.

The files come from `.github/workflows/wheels.yml`, which CI also runs on every pull request, installing
each wheel on its platform and running `scripts/smoke_wheel.py` against it:

| File | Built on | Runs on |
|---|---|---|
| `py3-none-manylinux_2_28_x86_64.whl` | the manylinux_2_28 image, x86_64 | Linux with glibc 2.28 or newer |
| `py3-none-manylinux_2_28_aarch64.whl` | the manylinux_2_28 image, arm64 | Linux with glibc 2.28 or newer |
| `py3-none-macosx_12_0_arm64.whl` | macOS, Apple silicon | macOS 12 or newer |
| `.tar.gz` | | wherever Go and a C compiler are installed |

The library is loaded with ctypes, so one wheel per platform serves every Python 3. `auditwheel` and
`delocate` check each library against its tag before it is uploaded. The image digests are pinned in
`wheels.yml`, the tools in the `release` dependency group in `pyproject.toml`, and the macOS deployment
target is `MACOS_TARGET` in `hatch_build.py`, the oldest macOS the Go release in `native/go.mod` runs on.

## Rules

**This repository is public, and it is a finished product.** People judge the project by what is in it.

- No scratch files, diagnostic scripts, saved test output, logs, debug logging, commented-out code,
  dead code, placeholder text or notes-to-self.
- Commits and pull request titles are written for a stranger reading them in a year.
- Documentation is never stale. The README's Python snippets run in `tests/test_readme.py`; a change
  that alters what one does changes the snippet and its expected output in the same pull request.
- Less code. Fix the main flow; no special cases at a call site.
- Fail loudly. No fallbacks that turn an error into a silent wrong answer: an unknown browser version
  raises, and so does a solver without a proxy.
- Read the provider's documentation before writing against a third-party API. Never infer an
  endpoint, a field or a limit.
- Comments say why, in a sentence or two. Simple code needs none.
- Every bug gets a regression test that fails before the fix. No flaky tests: an intermittent failure
  is non-deterministic code, never a reason to retry or skip.
- Never commit a credential, in code, fixtures or commit messages.
- Dependencies are pinned exactly in `pyproject.toml`. Only browserforge, whose data ages, is moved
  automatically, by that job. Adding one is a decision; say why in the pull request.
