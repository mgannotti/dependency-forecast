"""Tests for dependency-forecast.

The interesting cases are the ones a naive reader gets wrong: a lockfile that
disagrees with its manifest, a requirements.txt that is its own lockfile and so
should *not* be flagged for missing one, a malformed manifest that must not take
the whole run down with it, and the offline contract — nothing here is allowed
to invent a version, so the major-upgrade findings appear only when an export is
supplied.
"""

from __future__ import annotations

import json

import pytest

from dependency_forecast import analyze, load_outdated
from scoutkit.io import EvidenceError


class Args:
    def __init__(self, **kw):
        self.input = kw.pop("input")
        self.outdated = kw.pop("outdated", None)
        for k, v in kw.items():
            setattr(self, k, v)


def codes(report):
    return {f.code for f in report.findings}


def by_code(report, code):
    return next(f for f in report.findings if f.code == code)


# --- unbounded ranges (DF001) ----------------------------------------------

@pytest.mark.parametrize("spec", ["*", ">=1.0.0", ""])
def test_an_unbounded_range_is_high(write, spec):
    pkg = json.dumps({"dependencies": {"wildcard": spec}})
    report = analyze(Args(input=str(write("package.json", pkg))))
    assert "DF001" in codes(report)
    assert by_code(report, "DF001").severity == "high"


def test_a_bounded_caret_range_is_not_flagged(write):
    pkg = json.dumps({"dependencies": {"safe": "^1.2.3"}})
    report = analyze(Args(input=str(write("package.json", pkg))))
    assert "DF001" not in codes(report)


# --- drift and duplication (DF002, DF003) ----------------------------------

def test_a_lockfile_a_major_off_the_manifest_is_drift(repo):
    root = repo({
        "package.json": json.dumps({"dependencies": {"express": "^4.18.0"}}),
        "package-lock.json": json.dumps({
            "lockfileVersion": 3,
            "packages": {"": {"name": "x"}, "node_modules/express": {"version": "5.0.0"}},
        }),
    })
    report = analyze(Args(input=str(root)))
    assert "DF002" in codes(report)
    assert by_code(report, "DF002").severity == "high"


def test_a_matching_major_is_not_drift(repo):
    """4.18.0 declared, 4.19.2 locked — same major line, nothing to report."""
    root = repo({
        "package.json": json.dumps({"dependencies": {"express": "^4.18.0"}}),
        "package-lock.json": json.dumps({
            "lockfileVersion": 3,
            "packages": {"": {"name": "x"}, "node_modules/express": {"version": "4.19.2"}},
        }),
    })
    assert "DF002" not in codes(analyze(Args(input=str(root))))


def test_the_same_package_at_two_versions_is_duplication(repo):
    root = repo({
        "package.json": json.dumps({"dependencies": {"lodash": "^4.0.0"}}),
        "package-lock.json": json.dumps({
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "x"},
                "node_modules/lodash": {"version": "4.17.21"},
                "node_modules/a/node_modules/lodash": {"version": "3.10.1"},
            },
        }),
    })
    report = analyze(Args(input=str(root)))
    dup = by_code(report, "DF003")
    assert "4.17.21" in dup.evidence and "3.10.1" in dup.evidence


# --- unversioned sources (DF004) -------------------------------------------

@pytest.mark.parametrize("spec", [
    "git+https://example.test/x.git",
    "file:../local-x",
])
def test_a_git_or_local_pin_is_unversioned(write, spec):
    pkg = json.dumps({"dependencies": {"x": spec}})
    report = analyze(Args(input=str(write("package.json", pkg))))
    assert "DF004" in codes(report)


def test_go_mod_local_replace_is_unversioned(write):
    gomod = (
        "module example.test/app\n\ngo 1.21\n\n"
        "require github.com/pkg/errors v0.9.1\n\n"
        "replace github.com/pkg/errors => ../vendored/errors\n"
    )
    report = analyze(Args(input=str(write("go.mod", gomod))))
    assert "DF004" in codes(report)


# --- missing lockfile (DF005) ----------------------------------------------

def test_a_manifest_with_no_lockfile_is_reported(write):
    pkg = json.dumps({"dependencies": {"x": "^1.0.0"}})
    report = analyze(Args(input=str(write("package.json", pkg))))
    assert "DF005" in codes(report)


def test_a_requirements_file_is_its_own_lockfile(write):
    """A pinned requirements.txt is the lock; it must not be flagged for lacking one."""
    report = analyze(Args(input=str(write("requirements.txt", "requests==2.31.0\nflask==3.0.0\n"))))
    assert "DF005" not in codes(report)


# --- prerelease and prod/dev overlap (DF007, DF008) ------------------------

def test_a_prerelease_in_production_is_reported(write):
    pkg = json.dumps({"dependencies": {"nextgen": "2.0.0-rc1"}})
    report = analyze(Args(input=str(write("package.json", pkg))))
    assert "DF007" in codes(report)


def test_a_prerelease_only_in_dev_is_not_reported(write):
    pkg = json.dumps({"devDependencies": {"nextgen": "2.0.0-rc1"}})
    report = analyze(Args(input=str(write("package.json", pkg))))
    assert "DF007" not in codes(report)


def test_a_dependency_in_both_sets_is_reported(write):
    pkg = json.dumps({
        "dependencies": {"typescript": "^5.0.0"},
        "devDependencies": {"typescript": "^5.0.0"},
    })
    report = analyze(Args(input=str(write("package.json", pkg))))
    assert "DF008" in codes(report)


# --- top-heavy project (DF009) ---------------------------------------------

def test_more_dependencies_than_code_is_reported(repo):
    deps = {f"dep{i}": "^1.0.0" for i in range(21)}
    root = repo({
        "package.json": json.dumps({"dependencies": deps}),
        "src/app.js": "console.log(1);\n",
    })
    assert "DF009" in codes(analyze(Args(input=str(root))))


def test_a_small_project_is_not_top_heavy(repo):
    root = repo({
        "package.json": json.dumps({"dependencies": {"a": "^1.0.0", "b": "^1.0.0"}}),
        "src/app.js": "console.log(1);\n",
    })
    assert "DF009" not in codes(analyze(Args(input=str(root))))


# --- outdated export (DF006, DF010) ----------------------------------------

def test_major_findings_need_the_export(write):
    """Without --outdated the skill reports drift but never a newer version."""
    pkg = json.dumps({"dependencies": {"left-pad": "^1.0.0"}})
    report = analyze(Args(input=str(write("package.json", pkg))))
    assert "DF006" not in codes(report) and "DF010" not in codes(report)
    assert any("no --outdated export was supplied" in n.lower() for n in report.notes)


def test_npm_outdated_export_surfaces_a_major_upgrade(write):
    pkg = write("package.json", json.dumps({"dependencies": {"left-pad": "^1.0.0"}}))
    outdated = write("outdated.json", json.dumps({
        "left-pad": {"current": "1.3.0", "wanted": "1.3.0", "latest": "2.0.0"},
    }))
    report = analyze(Args(input=str(pkg), outdated=str(outdated)))
    assert "DF006" in codes(report)


def test_pip_outdated_export_and_many_majors_behind(write):
    req = write("requirements.txt", "legacy==1.0.0\n")
    outdated = write("outdated.json", json.dumps([
        {"name": "legacy", "version": "1.0.0", "latest_version": "6.0.0"},
    ]))
    report = analyze(Args(input=str(req), outdated=str(outdated)))
    assert "DF010" in codes(report)


def test_invalid_outdated_export_is_an_evidence_error(write):
    pkg = write("package.json", json.dumps({"dependencies": {"x": "^1.0.0"}}))
    bad = write("outdated.json", "not json at all")
    with pytest.raises(Exception):
        analyze(Args(input=str(pkg), outdated=str(bad)))


def test_outdated_loader_accepts_both_shapes(write):
    npm = write("npm.json", json.dumps({"a": {"current": "1.0.0", "latest": "2.0.0"}}))
    pip = write("pip.json", json.dumps([{"name": "a", "version": "1.0.0", "latest_version": "2.0.0"}]))
    assert load_outdated(str(npm)) == {"a": ("1.0.0", "2.0.0")}
    assert load_outdated(str(pip)) == {"a": ("1.0.0", "2.0.0")}


# --- other ecosystems ------------------------------------------------------

def test_pyproject_pep621_and_poetry_are_both_read(write):
    text = (
        "[project]\n"
        'name = "demo"\n'
        'dependencies = ["requests>=2.0", "flask==3.0.0"]\n\n'
        "[tool.poetry.dependencies]\n"
        'python = "^3.10"\n'
        'httpx = "*"\n'
    )
    report = analyze(Args(input=str(write("pyproject.toml", text))))
    names = {d["name"] for d in report.sections["dependencies"]}
    assert {"requests", "flask", "httpx"} <= names
    assert "python" not in names  # the interpreter is not a package
    assert "DF001" in codes(report)  # httpx = "*" is unbounded


def test_cargo_and_gemfile_git_and_path(repo):
    root = repo({
        "Cargo.toml": '[dependencies]\nserde = "1.0.0"\nlocal = { path = "../local" }\n',
        "Gemfile": 'gem "rails", "~> 7.0"\ngem "fromgit", git: "https://example.test/x.git"\n',
    })
    report = analyze(Args(input=str(root)))
    names = {d["name"] for d in report.sections["dependencies"]}
    assert {"serde", "local", "rails", "fromgit"} <= names
    assert "DF004" in codes(report)  # both the path crate and the git gem


def test_composer_platform_packages_are_skipped(write):
    text = json.dumps({"require": {"php": ">=8.1", "monolog/monolog": "^3.0"}})
    report = analyze(Args(input=str(write("composer.json", text))))
    names = {d["name"] for d in report.sections["dependencies"]}
    assert "monolog/monolog" in names and "php" not in names


# --- resilience and reproducibility ----------------------------------------

def test_a_malformed_manifest_does_not_sink_the_run(repo):
    root = repo({
        "package.json": "{ this is not json",
        "go.mod": "module example.test/app\n\ngo 1.21\n\nrequire github.com/x/y v1.0.0\n",
    })
    report = analyze(Args(input=str(root)))
    assert any("could not parse" in n.lower() for n in report.notes)
    assert any(d["name"] == "github.com/x/y" for d in report.sections["dependencies"])


def test_only_a_malformed_manifest_is_an_evidence_error(write):
    with pytest.raises(EvidenceError):
        analyze(Args(input=str(write("package.json", "{ broken"))))


def test_a_directory_with_no_manifests_is_an_evidence_error(repo):
    root = repo({"README.md": "# nothing to see\n", "src/app.py": "x = 1\n"})
    with pytest.raises(EvidenceError):
        analyze(Args(input=str(root)))


def test_report_is_reproducible(repo):
    root = repo({
        "package.json": json.dumps({"dependencies": {"lodash": "*", "express": "^4.0.0"}}),
        "package-lock.json": json.dumps({
            "lockfileVersion": 3,
            "packages": {"": {"name": "x"}, "node_modules/express": {"version": "5.0.0"}},
        }),
    })
    first = analyze(Args(input=str(root))).to_dict()
    second = analyze(Args(input=str(root))).to_dict()
    assert first == second


def test_upgrade_order_puts_breaking_first(write):
    """Unbounded and drift outrank a merely-unversioned source."""
    pkg = json.dumps({"dependencies": {
        "wildcard": "*",
        "vend": "git+https://example.test/vend.git",
    }})
    report = analyze(Args(input=str(write("package.json", pkg))))
    order = [e["name"] for e in report.sections["upgrade_order"]]
    assert order.index("wildcard") < order.index("vend")


# --- bundled template ------------------------------------------------------

def test_the_bundled_template_runs(template):
    templates_dir = template("dependency-forecast", "outdated.example.json").parent
    outdated = template("dependency-forecast", "outdated.example.json")
    report = analyze(Args(input=str(templates_dir), outdated=str(outdated)))
    present = codes(report)
    for expected in ("DF001", "DF002", "DF003", "DF004", "DF006", "DF007", "DF008", "DF010"):
        assert expected in present, f"template did not exercise {expected}"
    assert "DF005" not in present  # the lockfile is present
    assert report.verdict == "review"


# --------------------------------------------------------------------------- #
# Adversarial regression: valid JSON of the wrong shape.
#
# The parsers reach for `.get`, so a manifest containing `[1,2,3]` raised
# AttributeError - not a JSONDecodeError, so it escaped the handler and crashed
# with a raw traceback instead of exiting 3.
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("filename", [
    "package.json", "composer.json", "package-lock.json", "composer.lock",
])
@pytest.mark.parametrize("payload", ['[1,2,3]', '"a string"', '42', 'true'])
def test_valid_json_of_the_wrong_shape_does_not_crash(repo, filename, payload):
    root = repo({filename: payload})
    try:
        report = analyze(Args(input=str(root)))
    except EvidenceError:
        return  # an honest refusal is the other acceptable outcome
    assert report is not None


def test_a_wrong_shaped_manifest_is_reported_rather_than_silently_ignored(repo):
    root = repo({
        "package.json": "[1,2,3]",
        "sub/package.json": '{"name":"ok","dependencies":{"left-pad":"^1.0.0"}}',
    })
    report = analyze(Args(input=str(root)))
    assert any("could not parse" in n.lower() for n in report.notes), report.notes
