---
name: dependency-forecast
description: Read the manifests and lockfiles already on disk and report the effort and breakage the next upgrade is holding — unbounded ranges, a lockfile drifted a major from its manifest, the same package resolved at two versions, git or local pins, a manifest with no lockfile, prereleases in production. Trigger when the user says "/dependency-forecast", "how risky is this upgrade", "what will break if I update", "audit my dependencies", "are my deps pinned", "why do two installs differ", or hands over a repo and asks about upgrade risk. It never queries a registry and never invents a latest version; to compare against newer releases, pass an outdated export you generated yourself.
---

# Dependency Forecast

A dependency file is a promise about versions you have not installed yet. A range
with no ceiling promises to accept a major version nobody tested. A lockfile that
drifted a major away from its manifest promises that two checkouts of the same
commit are two different programs. None of it is visible until an unrelated
install resolves it — and by then it is a production incident, not a review
comment.

This reads what is already on disk and reports the bill before you pay it.

## The offline constraint is the whole design

This never contacts a registry. It cannot, and that is the point: a skill that
phones home is a skill you cannot run in CI, on an air-gapped box, or against a
customer's tree you are not allowed to install. So it reads manifests and
lockfiles as evidence and reports what they already say — drift, unbounded
ranges, duplication, unreviewable sources — with no network and no install step.

The one thing a static read cannot know is what is *newer* than what you have.
That answer lives in a registry, so you fetch it yourself with your own tooling
and hand it over:

```
npm outdated --json > outdated.json
pip list --outdated --format=json > outdated.json
```

Without it the skill still works and still reports everything above; it just says
plainly which findings needed the export and gives you the exact command. It will
never guess a "latest version" — a fabricated newest release is worse than an
admitted gap.

## Inputs

`--input` is a repository, a manifest directory, or a single manifest file. These
manifests are read (standard library only):

`package.json` · `package-lock.json` · `requirements.txt` · `pyproject.toml` ·
`go.mod` · `Cargo.toml` · `Gemfile` · `composer.json`, plus the lockfiles
`composer.lock`, `Cargo.lock`, `poetry.lock`, and `Gemfile.lock`.

`--outdated` is optional: the JSON export from the commands above.

```
sample-project/
  package.json          # declares ^4.18.0
  package-lock.json     # resolved 5.0.0  -> DF002 drift
```

## How to run it

```
python scripts/dependency_forecast.py --input path/to/repo --outdir out/dependency-forecast
```

With an export, to unlock the major-upgrade findings:

```
python scripts/dependency_forecast.py --input path/to/repo \
    --outdated outdated.json --outdir out/dependency-forecast
```

## What you get

A ranked **upgrade order**: the dependencies that break *without anyone choosing
to change them* — unbounded ranges and major drift — come first, because those
are the ones an unrelated install trips over. Then the deliberate work:
prereleases, unversioned sources, and (with an export) the majors you are behind.

## What it detects

- `DF001` **a range with no upper bound** (`*`, `>=x`, empty). High — one
  unrelated install resolves it to an untested major.
- `DF002` **the lockfile drifted a major from the manifest**. High — the
  declared range and the installed tree disagree about which version this is.
- `DF003` **the same package at two or more versions in one lockfile** — every
  copy ships.
- `DF004` **a git URL or local path pin** — unversioned and unreviewable.
- `DF005` **a manifest with no lockfile** — two installs are not the same
  project, and nothing here can say how far apart.
- `DF006` **a major upgrade is available** (needs `--outdated`) — effort
  estimated from how many manifests declare it and whether it is direct.
- `DF007` **a prerelease pinned in a production dependency**.
- `DF008` **a dependency declared as both production and dev**.
- `DF009` **more direct dependencies than first-party source files** — a
  top-heavy project. Low.
- `DF010` **a package many majors behind** (needs `--outdated`) — the upgrade is
  a project, not a bump.

## Limits — state these when you report

- **It never knows what is newer.** DF006 and DF010 are the only findings that
  need the `--outdated` export, and without it the report says so and stops
  rather than guessing. No finding ever names a "latest version" this skill
  invented.
- **`pyproject.toml` and `Cargo.toml` are read with a small, documented regex,
  not a TOML parser.** Standard `[project]` arrays and `[tool.poetry]` /
  `[dependencies]` tables are handled; exotic nesting, inline tables, and
  multi-line values may be missed. The manifest is never rewritten.
- **Cargo's implicit-caret semantics are not applied** — a bare `"1.2.3"` is
  reported as exact even though Cargo treats it as `^1.2.3`.
- **`yarn.lock`, `pnpm-lock.yaml`, `go.sum`, and `Pipfile.lock` are recognized
  for pairing but not parsed** for resolved versions, so DF002 and DF003 do not
  cover them. Their presence still clears DF005.
- **Drift and duplication are scoped by directory and ecosystem.** A monorepo
  with several projects is read project-by-project, not cross-linked.
- **DF009 is a ratio, not a verdict.** A dependency-heavy project can be entirely
  correct; the finding is a prompt to look, not a defect.

## Guardrails

Reads manifests and lockfiles and an optional export. Writes three artifacts to
your output directory and nothing else. No registry call, no install, no network,
no lockfile regenerated, no manifest edited. It describes the tree; it does not
touch it.
