# Repository Notes

- Use `uv run` for Python commands in this repository.
- Prefer the standard repo scripts in [`scripts/`](scripts) (a git submodule, `lextudio/pysnmp-scripts`) over ad hoc Python commands when they cover the task.
- Use [`scripts/prepare.py`](scripts/prepare.py) to pin or switch Python versions and to prepare the virtual environment.
- Use [`scripts/tests.py`](scripts/tests.py) to run tests instead of invoking other Python test commands directly.
- Lint and format with `ruff` 0.11.7 (`uvx ruff@0.11.7 check` / `format`).

## Preparing a New Version

1. `uv run scripts/tests.py`
2. `uv run scripts/bump.py` (patch by default; `--minor`/`--major`), then add the release notes to `CHANGES.rst` (see [Release Notes](#release-notes)).
3. `uv run scripts/build.py`

## Publishing a New Version

1. Commit the changes (including `uv.lock`).
2. `git tag vX.Y.Z` and push the branch and tag to the `origin` remote (see `[tool.publish]` in `pyproject.toml`).
3. `uv run scripts/publish.py` (try `--dry-run` first).

Confirm with the maintainer before pushing tags or publishing.

## Release Notes

Keep each `CHANGES.rst` entry short, like the earlier revisions:

- One bullet per user-visible change; merge related fixes into one bullet. Usually 1-4 bullets per revision.
- One line per bullet, two at most (wrap at 79 columns), in past tense: "Fixed ...", "Added ...", "Dropped ...", "Bumped ...".
- Say what changed for users, not how: no RFC section numbers, internal class/method names, or issue/PR numbers.
- Leave out tests, refactors, and other internal changes.
- Use today's date, in the form `Dec 05, 2026`.
