# wheeltruth

**Your tests passed. Your published wheel is missing files.**

`wheeltruth` checks that your built wheel/sdist actually contains everything the
package needs — before your users find out the hard way.

## The problem

`twine check` verifies your README renders. Nothing in the standard toolchain
verifies that the *files* made it into the artifact. Two real cases from 2026:

- **MLX v0.32.0** (2026-07-25): the macOS ARM64 wheel shipped `py.typed` but
  silently dropped every `.pyi` stub the previous release had. Downstream type
  checking broke, and the test suite never noticed — because tests run against
  the source tree, not the wheel.
- **OpenSpace** (2026-06-14): a tracked `host_skills/` directory vanished from
  the built distribution, breaking integrations for everyone who installed it.

Build backends, MANIFEST.in glitches, and `package-data` misconfigurations drop
files quietly. `wheeltruth` inspects the artifact itself — the thing PyPI
actually serves — not your repo.

## Install

```bash
pip install wheeltruth
```

## Usage

```bash
# Check one or more built artifacts
wheeltruth check dist/*

# Compare a wheel against its sdist (catches files dropped between the two)
wheeltruth check dist/mypkg-1.0-py3-none-any.whl dist/mypkg-1.0.tar.gz

# Also verify expected packages from the project config
wheeltruth check dist/* --project .

# Install into a throwaway venv and import every top-level module
wheeltruth check dist/*.whl --smoke

# Markdown or machine-readable JSON reports
wheeltruth check dist/ --report md
wheeltruth check dist/ --report json
```

Exit code is `0` when clean, `1` when issues are found — drop it straight into CI:

```yaml
- name: Build
  run: python -m build
- name: Verify artifacts
  run: |
    pip install wheeltruth
    wheeltruth check dist/*
```

## What it checks

- Wheel filenames, metadata headers, distribution names and versions, WHEEL
  tags, duplicate ZIP entries, and unsafe paths. Version comparisons account
  for common equivalent PEP 440 forms.
- RECORD completeness, duplicate rows, malformed or weak hashes, sizes, and
  streamed digest verification. Entry points are checked for their module and,
  for Python source, their first attribute. Compiled extensions are supported.
- Typing coverage for compiled extensions in typed packages, and orphan stubs.
- Sdist metadata and unsafe paths. Wheel and sdist files are compared after
  pairing by distribution and version, including `src/` layouts. Supported
  sdists are `.tar.gz`, `.tgz`, `.zip`, `.tar.bz2`, `.tar.xz`, and `.tar`.
- With `--project`, configured or discovered top-level packages and modules
  are checked against the wheel. `expected_packages_from_project` returns
  `(name, tops)`, including declared `py-modules` in `tops`.
- With `--smoke`, the wheel is installed without dependencies into a temporary
  venv and up to 25 top-level modules and namespace packages are imported.

Directory arguments are expanded non-recursively in sorted order. `--quiet`
suppresses text and Markdown; explicitly requested JSON is still printed.
Warnings and errors produce exit code 1, while informational findings do not.

## Limitations (v0.3)

- This is a check-only tool. Project parsing and expected files are heuristics,
  not proof; unusual layouts and dynamic configuration can be missed.
- Top-level `.py` files in an sdist are expected in the wheel, except
  `setup.py`, `conftest.py`, and `noxfile.py`. Cache files and egg-info
  contents are ignored in the comparison.
- Static entry-point checks cannot establish dynamically created attributes;
  unparseable source and compiled extensions are not checked for attributes.
- Smoke tests need `venv` and `pip`, omit dependencies, and import at most 25
  modules. Stub checks cannot determine what a previous release shipped.

## Changelog

**0.3.0** — Hardened wheel, metadata, RECORD and entry-point checks; added
sdist formats, project configuration support, isolated smoke tests, directory
inputs and JSON reports.

## License

MIT
