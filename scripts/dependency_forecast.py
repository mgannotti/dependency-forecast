#!/usr/bin/env python3
"""dependency-forecast — the upgrade bill, read before you upgrade anything.

A dependency file is a promise about versions you have not installed yet. A
range with no ceiling promises to accept a major version nobody tested; a
lockfile that drifted a major away from its manifest promises that two checkouts
of the same commit are two different programs. Nothing here is visible until an
unrelated install resolves it, and by then it is a production incident rather
than a review comment.

This reads the manifests and lockfiles already on disk and reports the effort
and the breakage the next upgrade is holding — drift, unbounded ranges,
duplication, unreviewable sources — before anyone runs the upgrade.

It never queries a registry and never invents a "latest version". The one thing
it cannot know — what is newer than what you have — you supply yourself with an
export your own tooling produced (``npm outdated --json``, ``pip list --outdated
--format=json``), and every analysis that needed it says so.

Offline. Read-only. The manifest is evidence, not a target.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from scoutkit import (  # noqa: E402
    Finding,
    RangeKind,
    Report,
    Severity,
    bump_kind,
    classify_path,
    iter_repo_files,
    parse_version,
    range_kind,
    read_text,
    relative_label,
    truncate,
)
from scoutkit.cli import run  # noqa: E402
from scoutkit.io import EvidenceError  # noqa: E402

SKILL = "dependency-forecast"
TITLE = "Dependency Forecast — the upgrade bill, before you upgrade"

# More direct dependencies than this, or more than the project has source files,
# and the project is mostly other people's code.
LARGE_DIRECT_DEPS = 20
VERY_LARGE_DIRECT_DEPS = 50
# This many majors behind and the upgrade is a project, not a bump.
MANY_MAJORS = 3

PRODUCTION = "production"
DEVELOPMENT = "development"

# A manifest declares intent; a lockfile records what intent resolved to.
MANIFEST_ECOSYSTEM = {
    "package.json": "npm",
    "requirements.txt": "pip",
    "requirements-dev.txt": "pip",
    "pyproject.toml": "pip",
    "go.mod": "go",
    "cargo.toml": "cargo",
    "gemfile": "rubygems",
    "composer.json": "composer",
}
LOCKFILE_ECOSYSTEM = {
    "package-lock.json": "npm",
    "npm-shrinkwrap.json": "npm",
    "yarn.lock": "npm",
    "pnpm-lock.yaml": "npm",
    "cargo.lock": "cargo",
    "composer.lock": "composer",
    "gemfile.lock": "rubygems",
    "poetry.lock": "pip",
    "pipfile.lock": "pip",
    "go.sum": "go",
}
# Lockfiles whose resolved versions this reads. The rest are recognized for
# pairing (a manifest without one is DF005) but their bodies are not parsed,
# because doing it in the standard library alone would be a guess.
DEEP_PARSED_LOCKS = frozenset({
    "package-lock.json", "npm-shrinkwrap.json", "composer.lock",
    "cargo.lock", "gemfile.lock", "poetry.lock",
})
# A manifest is satisfied by any one of these sitting next to it.
LOCKFILE_EXPECTED_FOR = {
    "package.json": {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"},
    "cargo.toml": {"cargo.lock"},
    "composer.json": {"composer.lock"},
    "gemfile": {"gemfile.lock"},
    "pyproject.toml": {"poetry.lock", "pipfile.lock", "requirements.txt", "pdm.lock", "uv.lock"},
    "go.mod": {"go.sum"},
    # requirements.txt is its own lock when pinned, so it never asks for another.
}

# The numeric core of a spec, prerelease suffix included, wherever it sits in the
# range syntax: ^1.2.0, >=2.0.0-rc1, ~> 7.0, ==3.1.
_VER_TOKEN = re.compile(
    r"\d+(?:\.\d+)*(?:[-._]?(?:a|b|c|rc|alpha|beta|pre|preview|dev)[.-]?\d*)?"
)


@dataclass(frozen=True, slots=True)
class Dependency:
    """One declared dependency, from one manifest."""

    name: str
    ecosystem: str
    spec: str
    section: str
    manifest: str
    indirect: bool = False


@dataclass(frozen=True, slots=True)
class Locked:
    """One resolved version, from one lockfile."""

    name: str
    ecosystem: str
    version: str
    lockfile: str


def _dirname(label: str) -> str:
    return label.rsplit("/", 1)[0] if "/" in label else ""


def _anchor(spec: str):
    """The concrete version a range is anchored to, or None."""
    match = _VER_TOKEN.search(spec or "")
    return parse_version(match.group(0)) if match else None


# --- manifest parsers ------------------------------------------------------

def _parse_package_json(data, label: str) -> list[Dependency]:
    deps: list[Dependency] = []
    sections = {
        "dependencies": PRODUCTION,
        "devDependencies": DEVELOPMENT,
        "peerDependencies": "peer",
        "optionalDependencies": "optional",
    }
    for key, section in sections.items():
        block = data.get(key)
        if isinstance(block, dict):
            for name, spec in block.items():
                deps.append(Dependency(str(name), "npm", str(spec), section, label))
    return deps


def _parse_composer_json(data, label: str) -> list[Dependency]:
    deps: list[Dependency] = []
    for key, section in (("require", PRODUCTION), ("require-dev", DEVELOPMENT)):
        block = data.get(key)
        if isinstance(block, dict):
            for name, spec in block.items():
                # php and ext-* are platform requirements, not packages.
                if "/" not in str(name):
                    continue
                deps.append(Dependency(str(name), "composer", str(spec), section, label))
    return deps


def _pep508(req: str) -> tuple[str, str]:
    """Split a PEP 508 requirement into (name, spec). Deliberately simple."""
    req = req.split(";", 1)[0].strip()  # drop environment markers
    body = req.strip()
    if " @ " in body:  # name @ url — a direct reference, unversioned
        name, url = body.split("@", 1)
        return name.strip(), url.strip()
    match = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$", body)
    if not match:
        return body, ""
    return match.group(1), match.group(3).strip()


def _parse_requirements(text: str, label: str) -> list[Dependency]:
    section = DEVELOPMENT if "dev" in label.rsplit("/", 1)[-1].lower() else PRODUCTION
    deps: list[Dependency] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(("-r", "--", "-c", "-f", "-i")):
            continue
        if line.startswith("-e "):
            line = line[3:].strip()
        line = re.split(r"\s+#", line, maxsplit=1)[0].strip()
        if not line:
            continue
        name, spec = _pep508(line)
        if name:
            deps.append(Dependency(name, "pip", spec, section, label))
    return deps


def _toml_table_body(text: str, header: str) -> str:
    """Lines belonging to a ``[header]`` table, up to the next table header.

    A deliberately small reader, not a TOML parser: it understands table headers
    and nothing about nested inline tables or multi-line values.
    """
    out: list[str] = []
    capturing = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            capturing = stripped == f"[{header}]"
            continue
        if capturing:
            out.append(line)
    return "\n".join(out)


def _toml_array(text: str, key: str) -> list[str]:
    """Quoted strings inside a ``key = [ ... ]`` array, spanning newlines."""
    match = re.search(rf"(?m)^\s*{re.escape(key)}\s*=\s*\[", text)
    if not match:
        return []
    depth = 1
    buf: list[str] = []
    for ch in text[match.end():]:
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0:
                break
        buf.append(ch)
    return re.findall(r"""["']([^"']+)["']""", "".join(buf))


def _toml_value_spec(rhs: str) -> str:
    """The spec inside a TOML value: a bare string, or version/git/path of a table."""
    rhs = rhs.strip()
    if rhs[:1] in {'"', "'"}:
        inner = re.match(r"""["']([^"']*)["']""", rhs)
        return inner.group(1) if inner else ""
    if rhs.startswith("{"):
        for field_name in ("version", "git", "path"):
            found = re.search(rf"""{field_name}\s*=\s*["']([^"']+)["']""", rhs)
            if found:
                return found.group(1)
        return ""
    return rhs.strip("\"'")


def _parse_pyproject(text: str, label: str) -> list[Dependency]:
    deps: list[Dependency] = []
    seen: set[tuple[str, str]] = set()

    def add(name: str, spec: str, section: str) -> None:
        name = name.strip()
        if not name or name.lower() == "python":
            return
        key = (name, section)
        if key in seen:
            return
        seen.add(key)
        deps.append(Dependency(name, "pip", spec.strip(), section, label))

    # PEP 621: [project] dependencies = ["requests>=2", ...]
    for req in _toml_array(text, "dependencies"):
        name, spec = _pep508(req)
        add(name, spec, PRODUCTION)
    opt_body = _toml_table_body(text, "project.optional-dependencies")
    for group_key in re.findall(r"(?m)^\s*([A-Za-z0-9_.-]+)\s*=\s*\[", opt_body):
        for req in _toml_array(opt_body, group_key):
            name, spec = _pep508(req)
            add(name, spec, DEVELOPMENT)

    # Poetry: [tool.poetry.dependencies] name = "^1.2"
    poetry_tables = [
        ("tool.poetry.dependencies", PRODUCTION),
        ("tool.poetry.dev-dependencies", DEVELOPMENT),
        ("tool.poetry.group.dev.dependencies", DEVELOPMENT),
        ("tool.poetry.group.test.dependencies", DEVELOPMENT),
    ]
    for header, section in poetry_tables:
        body = _toml_table_body(text, header)
        for line in body.splitlines():
            match = re.match(r"^\s*([A-Za-z0-9._-]+)\s*=\s*(.+?)\s*$", line)
            if match:
                add(match.group(1), _toml_value_spec(match.group(2)), section)
    return deps


def _parse_cargo_toml(text: str, label: str) -> list[Dependency]:
    deps: list[Dependency] = []
    tables = [
        ("dependencies", PRODUCTION),
        ("dev-dependencies", DEVELOPMENT),
        ("build-dependencies", DEVELOPMENT),
    ]
    for header, section in tables:
        body = _toml_table_body(text, header)
        for line in body.splitlines():
            match = re.match(r"^\s*([A-Za-z0-9._-]+)\s*=\s*(.+?)\s*$", line)
            if match:
                deps.append(Dependency(
                    match.group(1), "cargo", _toml_value_spec(match.group(2)), section, label))
    return deps


def _parse_gemfile(text: str, label: str) -> list[Dependency]:
    deps: list[Dependency] = []
    dev_stack: list[bool] = []
    for raw in text.splitlines():
        line = raw.strip()
        group = re.match(r"^group\b(.*?)\bdo\b", line)
        if group:
            names = group.group(1).lower()
            dev_stack.append(("development" in names) or ("test" in names))
            continue
        if line == "end" and dev_stack:
            dev_stack.pop()
            continue
        gem = re.match(r"""^gem\s+["']([^"']+)["']\s*(.*)$""", line)
        if not gem:
            continue
        name = gem.group(1)
        rest = gem.group(2)
        section = DEVELOPMENT if any(dev_stack) else PRODUCTION
        if re.search(r"""\bgit:\s*["']|\bgithub:\s*["']""", rest):
            found = re.search(r"""(?:git|github):\s*["']([^"']+)["']""", rest)
            spec = ("git+" if found and "github:" in rest else "") + (found.group(1) if found else "git")
        elif re.search(r"""\bpath:\s*["']""", rest):
            found = re.search(r"""path:\s*["']([^"']+)["']""", rest)
            spec = "file:" + (found.group(1) if found else "")
        else:
            versions = re.findall(r"""["']([^"']+)["']""", re.split(r"#", rest, maxsplit=1)[0])
            spec = ", ".join(v for v in versions if _VER_TOKEN.search(v) or v in {"*", ""})
        deps.append(Dependency(name, "rubygems", spec, section, label))
    return deps


def _parse_go_mod(text: str, label: str) -> list[Dependency]:
    deps: list[Dependency] = []
    in_block = False
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        require = None
        if in_block and line:
            require = line
        else:
            single = re.match(r"^require\s+(\S+\s+\S+.*)$", line)
            if single:
                require = single.group(1)
        if require:
            indirect = "// indirect" in require
            require = re.split(r"\s*//", require, maxsplit=1)[0].strip()
            parts = require.split()
            if len(parts) >= 2:
                deps.append(Dependency(parts[0], "go", parts[1], PRODUCTION, label, indirect))
            continue
        replace = re.match(r"^replace\s+(\S+)(?:\s+\S+)?\s*=>\s*(\S+)", line)
        if replace and re.match(r"^(\.{1,2}/|/)", replace.group(2)):
            deps.append(Dependency(replace.group(1), "go", "file:" + replace.group(2), PRODUCTION, label))
    return deps


# --- lockfile parsers ------------------------------------------------------

def _walk_npm_deps(node, label: str, out: list[Locked]) -> None:
    if not isinstance(node, dict):
        return
    for name, meta in node.items():
        if isinstance(meta, dict):
            version = meta.get("version")
            if isinstance(version, str):
                out.append(Locked(str(name), "npm", version, label))
            _walk_npm_deps(meta.get("dependencies"), label, out)


def _parse_package_lock(data, label: str) -> list[Locked]:
    out: list[Locked] = []
    packages = data.get("packages")
    if isinstance(packages, dict):
        for pkg_path, meta in packages.items():
            if not pkg_path or not isinstance(meta, dict):
                continue
            name = pkg_path.split("node_modules/")[-1]
            version = meta.get("version")
            if name and isinstance(version, str):
                out.append(Locked(name, "npm", version, label))
    _walk_npm_deps(data.get("dependencies"), label, out)
    return out


def _parse_composer_lock(data, label: str) -> list[Locked]:
    out: list[Locked] = []
    for key in ("packages", "packages-dev"):
        block = data.get(key)
        if isinstance(block, list):
            for item in block:
                if isinstance(item, dict) and item.get("name") and item.get("version"):
                    out.append(Locked(str(item["name"]), "composer", str(item["version"]), label))
    return out


def _parse_toml_package_lock(text: str, ecosystem: str, label: str) -> list[Locked]:
    """Resolved versions from a ``[[package]]`` lockfile (Cargo.lock, poetry.lock)."""
    out: list[Locked] = []
    name = version = None
    for raw in text.splitlines():
        line = raw.strip()
        if line == "[[package]]":
            name = version = None
            continue
        got_name = re.match(r"""^name\s*=\s*["']([^"']+)["']""", line)
        if got_name:
            name = got_name.group(1)
            continue
        got_version = re.match(r"""^version\s*=\s*["']([^"']+)["']""", line)
        if got_version and name:
            version = got_version.group(1)
            out.append(Locked(name, ecosystem, version, label))
    return out


def _parse_gemfile_lock(text: str, label: str) -> list[Locked]:
    out: list[Locked] = []
    for raw in text.splitlines():
        match = re.match(r"^ {4}([A-Za-z0-9._-]+) \(([^)]+)\)\s*$", raw)
        if match and parse_version(match.group(2)) is not None:
            out.append(Locked(match.group(1), "rubygems", match.group(2), label))
    return out


# --- analysis --------------------------------------------------------------

def load_outdated(path: str) -> dict[str, tuple[str, str]]:
    """Normalize a user-supplied outdated export to ``{name: (current, latest)}``.

    Accepts the two shapes people already have: ``npm outdated --json`` (an
    object keyed by package) and ``pip list --outdated --format=json`` (a list).
    """
    raw = json.loads(read_text(path))
    result: dict[str, tuple[str, str]] = {}
    if isinstance(raw, dict):  # npm outdated --json
        for name, info in raw.items():
            if not isinstance(info, dict):
                continue
            current = str(info.get("current") or info.get("wanted") or "")
            latest = str(info.get("latest") or info.get("wanted") or "")
            if current and latest:
                result[str(name)] = (current, latest)
    elif isinstance(raw, list):  # pip list --outdated --format=json
        for item in raw:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "")
            current = str(item.get("version") or "")
            latest = str(item.get("latest_version") or item.get("latest") or "")
            if name and current and latest:
                result[name] = (current, latest)
    else:
        raise EvidenceError(
            "--outdated must be an npm 'outdated --json' object or a pip "
            "'list --outdated --format=json' array"
        )
    if not result:
        raise EvidenceError(
            "--outdated parsed to no packages; expected npm 'outdated --json' or "
            "pip 'list --outdated --format=json'"
        )
    return result


def _read_manifests(target: Path):
    """Walk the input once, parsing every manifest and lockfile it recognizes."""
    root = target if target.is_dir() else target.parent
    deps: list[Dependency] = []
    locked: list[Locked] = []
    manifests: list[tuple[str, str, str]] = []   # (label, basename_lower, ecosystem)
    lockfiles: list[tuple[str, str, str]] = []
    notes: list[str] = []
    source_files = 0
    parsed_ok = 0

    for path in iter_repo_files(target):
        label = relative_label(path, root)
        base = path.name.lower()
        if classify_path(label) == "source":
            source_files += 1

        if base in MANIFEST_ECOSYSTEM:
            eco = MANIFEST_ECOSYSTEM[base]
            manifests.append((label, base, eco))
            try:
                text = read_text(path)
                if base in {"package.json", "composer.json"}:
                    data = json.loads(text)
                    parsed = (_parse_package_json if base == "package.json"
                              else _parse_composer_json)(data, label)
                elif base in {"requirements.txt", "requirements-dev.txt"}:
                    parsed = _parse_requirements(text, label)
                elif base == "pyproject.toml":
                    parsed = _parse_pyproject(text, label)
                elif base == "cargo.toml":
                    parsed = _parse_cargo_toml(text, label)
                elif base == "gemfile":
                    parsed = _parse_gemfile(text, label)
                elif base == "go.mod":
                    parsed = _parse_go_mod(text, label)
                else:
                    parsed = []
                deps.extend(parsed)
                parsed_ok += 1
            except json.JSONDecodeError as exc:
                notes.append(f"Could not parse {label} (invalid JSON: {exc.msg}); it was skipped.")
            except (AttributeError, TypeError) as exc:
                # Valid JSON of the wrong shape: `[1,2,3]` where an object was
                # expected. The parsers reach for `.get`, which is neither a
                # decode error nor something a caller should see as a traceback.
                notes.append(f"Could not parse {label} (unexpected structure: {exc}); it was skipped.")

        elif base in LOCKFILE_ECOSYSTEM:
            eco = LOCKFILE_ECOSYSTEM[base]
            lockfiles.append((label, base, eco))
            if base not in DEEP_PARSED_LOCKS:
                continue
            try:
                text = read_text(path)
                if base in {"package-lock.json", "npm-shrinkwrap.json"}:
                    locked.extend(_parse_package_lock(json.loads(text), label))
                elif base == "composer.lock":
                    locked.extend(_parse_composer_lock(json.loads(text), label))
                elif base == "cargo.lock":
                    locked.extend(_parse_toml_package_lock(text, "cargo", label))
                elif base == "poetry.lock":
                    locked.extend(_parse_toml_package_lock(text, "pip", label))
                elif base == "gemfile.lock":
                    locked.extend(_parse_gemfile_lock(text, label))
            except json.JSONDecodeError as exc:
                notes.append(f"Could not parse lockfile {label} (invalid JSON: {exc.msg}); it was skipped.")
            except (AttributeError, TypeError) as exc:
                notes.append(f"Could not parse lockfile {label} (unexpected structure: {exc}); "
                             f"it was skipped.")

    return deps, locked, manifests, lockfiles, notes, source_files, parsed_ok


def analyze(args: argparse.Namespace) -> Report:
    target = Path(args.input)
    deps, locked, manifests, lockfiles, parse_notes, source_files, parsed_ok = _read_manifests(target)

    if not manifests:
        raise EvidenceError(
            f"no dependency manifests found under {target}. Point --input at a "
            f"repository or a directory holding one of: package.json, "
            f"requirements.txt, pyproject.toml, go.mod, Cargo.toml, Gemfile, composer.json"
        )
    if parsed_ok == 0:
        raise EvidenceError(
            f"found {len(manifests)} manifest(s) under {target} but none could be parsed. "
            f"{' '.join(parse_notes)}".strip()
        )

    outdated = load_outdated(args.outdated) if getattr(args, "outdated", None) else None

    report = Report(skill=SKILL, subject=target.name or str(target))

    def add(code: str, severity: str, title: str, detail: str, locator: str, fix: str,
            evidence: str = "") -> None:
        report.add(Finding(code=code, severity=severity, title=title, detail=detail,
                           locator=locator, evidence=evidence, recommendation=fix))

    # Indexes.
    lockfile_labels = {label for label, _, _ in lockfiles}
    lockfile_dirs = {(eco, _dirname(label)) for label, _, eco in lockfiles}
    lockfile_bases_by_dir: dict[str, set[str]] = {}
    for label, base, _ in lockfiles:
        lockfile_bases_by_dir.setdefault(_dirname(label), set()).add(base)

    # (ecosystem, dir, name) -> resolved versions, for drift.
    locked_by_scope: dict[tuple[str, str, str], set[str]] = {}
    # lockfile label -> {name: {versions}}, for duplication.
    versions_in_lock: dict[str, dict[str, set[str]]] = {}
    for lv in locked:
        locked_by_scope.setdefault((lv.ecosystem, _dirname(lv.lockfile), lv.name), set()).add(lv.version)
        versions_in_lock.setdefault(lv.lockfile, {}).setdefault(lv.name, set()).add(lv.version)

    direct_names_by_eco: dict[str, set[str]] = {}
    prod_names_by_eco: dict[str, set[str]] = {}
    dev_names_by_eco: dict[str, set[str]] = {}
    manifests_declaring: dict[str, set[str]] = {}
    for dep in deps:
        if not dep.indirect:
            direct_names_by_eco.setdefault(dep.ecosystem, set()).add(dep.name)
        if dep.section == PRODUCTION:
            prod_names_by_eco.setdefault(dep.ecosystem, set()).add(dep.name)
        elif dep.section == DEVELOPMENT:
            dev_names_by_eco.setdefault(dep.ecosystem, set()).add(dep.name)
        manifests_declaring.setdefault(dep.name, set()).add(dep.manifest)

    # Per-dependency findings, plus the reasons that feed the upgrade order.
    upgrade_reasons: dict[tuple[str, str, str], list[str]] = {}

    def note_reason(dep: Dependency, reason: str) -> None:
        upgrade_reasons.setdefault((dep.name, dep.ecosystem, dep.manifest), []).append(reason)

    emitted: set[tuple[str, str]] = set()

    def once(code: str, locator: str) -> bool:
        key = (code, locator)
        if key in emitted:
            return False
        emitted.add(key)
        return True

    for dep in deps:
        kind = range_kind(dep.spec)
        locator = f"{dep.manifest}::{dep.name}"
        declared = _anchor(dep.spec)

        if kind == RangeKind.ANY and once("DF001", locator):
            shown = dep.spec.strip() or "(empty)"
            add("DF001", Severity.HIGH, "A dependency range has no upper bound",
                f"`{dep.name}` is declared `{shown}` in the {dep.section} set. Nothing caps it, "
                f"so the next unrelated install can resolve it to a major version nobody here has "
                f"run, and it will happen without anyone choosing to upgrade.",
                locator, f"Pin `{dep.name}` to a range with a ceiling (a caret or an explicit "
                f"`<` bound) so a resolve cannot cross a major on its own.", shown)
            note_reason(dep, "unbounded range")

        if kind in {RangeKind.GIT, RangeKind.LOCAL} and once("DF004", locator):
            what = "a git URL" if kind == RangeKind.GIT else "a local path"
            add("DF004", Severity.MEDIUM, "A dependency points at an unversioned source",
                f"`{dep.name}` resolves from {what} (`{truncate(dep.spec, 60)}`). It carries no "
                f"version, is not reviewed like a release, and can change under you with no signal "
                f"in the manifest.",
                locator, f"Replace the {what} with a published, versioned release, or vendor the "
                f"code deliberately and record why.", truncate(dep.spec, 80))
            note_reason(dep, "unversioned source")

        if dep.section == PRODUCTION and declared is not None and declared.is_prerelease \
                and once("DF007", locator):
            add("DF007", Severity.MEDIUM, "A prerelease is pinned in a production dependency",
                f"`{dep.name}` is pinned to the prerelease `{declared}` in the production set. A "
                f"prerelease can be pulled or changed by its author and was never promised to be "
                f"stable.",
                locator, f"Move to a stable release of `{dep.name}` before shipping, or isolate it "
                f"behind a flag with an owner.", str(declared))
            note_reason(dep, "prerelease pinned")

        # DF002: the lockfile resolved a major away from what the manifest declares.
        if declared is not None:
            scope = (dep.ecosystem, _dirname(dep.manifest), dep.name)
            resolved = locked_by_scope.get(scope)
            if resolved:
                majors = {parse_version(v).major for v in resolved if parse_version(v)}
                if majors and declared.major not in majors and once("DF002", locator):
                    add("DF002", Severity.HIGH, "The lockfile drifted a major from the manifest",
                        f"`{dep.name}` is declared around `{declared}` but resolves to "
                        f"{', '.join(sorted(resolved))} in the lockfile — a different major line. "
                        f"The manifest and the installed tree disagree about which version this is.",
                        locator, f"Reconcile them: update the declared range to the major you "
                        f"actually run, or regenerate the lockfile against the manifest.",
                        f"declared {declared} / locked {', '.join(sorted(resolved))}")
                    note_reason(dep, "major drift from lockfile")

    # DF003: one lockfile carrying the same package at two or more versions.
    for lock_label in sorted(versions_in_lock):
        for name in sorted(versions_in_lock[lock_label]):
            versions = versions_in_lock[lock_label][name]
            if len(versions) >= 2:
                add("DF003", Severity.MEDIUM, "A package is present at several versions at once",
                    f"`{name}` resolves to {len(versions)} different versions "
                    f"({', '.join(sorted(versions))}) in {lock_label}. Every one of them ships; they "
                    f"cost bundle size and can disagree about shared state.",
                    f"{lock_label}::{name}", f"De-duplicate `{name}` to a single version "
                    f"(dedupe/resolutions), or record why two are required.",
                    ", ".join(sorted(versions)))

    # DF005: a manifest with no lockfile beside it.
    for label, base, _eco in sorted(manifests):
        expected = LOCKFILE_EXPECTED_FOR.get(base)
        if not expected:
            continue
        present = lockfile_bases_by_dir.get(_dirname(label), set())
        if not (present & expected):
            add("DF005", Severity.MEDIUM, "A manifest ships without a lockfile",
                f"{label} declares dependencies but no lockfile sits beside it. Two installs of "
                f"this project resolve independently, so they are not guaranteed to be the same "
                f"project — and nothing here can tell you how far apart they are.",
                label, f"Generate and commit the lockfile for this ecosystem "
                f"({', '.join(sorted(expected))}).", "")

    # DF008: a name declared in both the production and development sets.
    for eco in sorted(set(prod_names_by_eco) | set(dev_names_by_eco)):
        both = prod_names_by_eco.get(eco, set()) & dev_names_by_eco.get(eco, set())
        for name in sorted(both):
            add("DF008", Severity.LOW, "A dependency is declared as both production and dev",
                f"`{name}` ({eco}) appears in both the production and development sets. The two "
                f"declarations can specify different versions, and which one wins depends on install "
                f"order rather than intent.",
                f"{eco}::{name}", f"Declare `{name}` in exactly one set — production if the shipped "
                f"code imports it, development otherwise.", "")

    # DF009: a top-heavy project — more direct dependencies than first-party code.
    direct_total = sum(len(names) for names in direct_names_by_eco.values())
    if direct_total >= VERY_LARGE_DIRECT_DEPS or (
            source_files > 0 and direct_total >= LARGE_DIRECT_DEPS and direct_total > source_files):
        add("DF009", Severity.LOW, "The project has more dependencies than code",
            f"{direct_total} direct dependencies against {source_files} first-party source file(s). "
            f"Most of what ships is other people's code, and each of those is its own upgrade and "
            f"its own breakage surface.",
            f"{direct_total} direct deps", "Prune dependencies you can replace with a few lines, and "
            "treat the rest as a maintained surface, not a free one.",
            f"{direct_total} direct / {source_files} source files")

    # DF006 / DF010: what is newer than what you have — only with an export.
    all_direct = {name for names in direct_names_by_eco.values() for name in names}
    if outdated is not None:
        for name in sorted(outdated):
            current_raw, latest_raw = outdated[name]
            current = parse_version(current_raw)
            latest = parse_version(latest_raw)
            if current is None or latest is None:
                continue
            if bump_kind(current, latest) != "major":
                continue
            declaring = sorted(manifests_declaring.get(name, set()))
            direct = name in all_direct
            reach = (f"declared directly in {len(declaring)} manifest(s)" if direct
                     else "transitive — no manifest here declares it; it moves when a parent does")
            major_gap = latest.major - current.major
            if major_gap >= MANY_MAJORS:
                add("DF010", Severity.MEDIUM, "A dependency is many majors behind",
                    f"`{name}` is at `{current}`; `{latest}` is {major_gap} majors ahead. This is no "
                    f"longer a bump — each major between here and there has its own breaking changes "
                    f"to work through. It is {reach}.",
                    name, f"Plan `{name}` as a project: upgrade one major at a time, with tests "
                    f"between each. Do not jump the whole gap at once.",
                    f"{current} -> {latest}")
            else:
                effort = "a focused change" if direct else "coordination with whatever pulls it in"
                add("DF006", Severity.MEDIUM, "A major upgrade is available",
                    f"`{name}` can go from `{current}` to `{latest}`, a major move that may break "
                    f"callers. It is {reach}, so the upgrade is {effort}.",
                    name, f"Read the `{name}` {current.major}->{latest.major} migration notes, then "
                    f"upgrade behind tests.", f"{current} -> {latest}")

    # Upgrade order: what breaks without anyone choosing it goes first.
    weight = {
        "unbounded range": 3, "major drift from lockfile": 3,
        "prerelease pinned": 2, "unversioned source": 1,
    }
    upgrade_order = []
    for (name, eco, manifest), reasons in upgrade_reasons.items():
        uniq = sorted(set(reasons))
        upgrade_order.append({
            "name": name,
            "ecosystem": eco,
            "manifest": manifest,
            "reasons": uniq,
            "priority": sum(weight.get(r, 0) for r in uniq),
        })
    upgrade_order.sort(key=lambda e: (-e["priority"], e["name"], e["manifest"]))

    # Notes — every limit stated where the reader will see it.
    for message in parse_notes:
        report.note(message)
    if outdated is None:
        report.note(
            "No --outdated export was supplied, so nothing was compared against newer releases. "
            "DF006 (a major upgrade is available) and DF010 (many majors behind) need it. Generate "
            "one yourself with `npm outdated --json > outdated.json` or "
            "`pip list --outdated --format=json > outdated.json`, then pass --outdated."
        )
    unparsed_locks = sorted({base for _, base, _ in lockfiles if base not in DEEP_PARSED_LOCKS})
    if unparsed_locks:
        report.note(
            "These lockfiles were recognized for pairing but their resolved versions were not read "
            f"({', '.join(unparsed_locks)}); drift and duplication are not reported for them."
        )
    report.note(
        "pyproject.toml and Cargo.toml are read with a small, documented regex, not a TOML parser. "
        "Unusual nesting or inline tables may be missed; the manifest itself is never rewritten."
    )
    report.note(
        "This never contacts a registry and never invents a latest version. Anything about what is "
        "newer comes only from the --outdated export you supplied."
    )

    ecosystems = sorted({eco for _, _, eco in manifests})
    report.sections = {
        "dependencies": [
            {"name": d.name, "ecosystem": d.ecosystem, "spec": d.spec, "section": d.section,
             "manifest": d.manifest, "range_kind": range_kind(d.spec), "indirect": d.indirect}
            for d in sorted(deps, key=lambda d: (d.ecosystem, d.name, d.manifest, d.section))
        ],
        "manifests": sorted(label for label, _, _ in manifests),
        "lockfiles": sorted(label for label, _, _ in lockfiles),
        "upgrade_order": upgrade_order,
        "outdated": (
            {name: {"current": c, "latest": l} for name, (c, l) in sorted(outdated.items())}
            if outdated is not None else None
        ),
    }
    report.summary = {
        "manifests": len(manifests),
        "lockfiles": len(lockfiles),
        "ecosystems": ", ".join(ecosystems),
        "declarations": len(deps),
        "direct_dependencies": direct_total,
        "source_files": source_files,
        "unbounded": sum(1 for f in report.findings if f.code == "DF001"),
        "major_drift": sum(1 for f in report.findings if f.code == "DF002"),
        "outdated_supplied": outdated is not None,
    }
    report.decide_verdict()
    return report


def _extend(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--outdated",
        help="a JSON export you generated yourself: `npm outdated --json` or "
             "`pip list --outdated --format=json`. Enables the major-upgrade findings.",
    )


def main(argv: list[str] | None = None) -> int:
    return run(
        argv, skill=SKILL, title=TITLE,
        description="Project upgrade effort and breakage risk from manifests and lockfiles, offline.",
        analyze=analyze, extend=_extend,
    )


if __name__ == "__main__":
    raise SystemExit(main())
