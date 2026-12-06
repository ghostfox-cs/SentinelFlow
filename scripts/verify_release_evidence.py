"""Verify Windows and GitHub Actions evidence for the same release commit."""

import argparse
import json
import re
from hashlib import file_digest
from pathlib import Path
from xml.etree import ElementTree

from sentinelflow import __version__


REVISION_PATTERN = r"(?:[0-9a-f]{40}|[0-9a-f]{64})"
LOOPBACK = r"127\.0\.0\.1:[1-9][0-9]{0,4}"
LINUX_REQUIRED = {
    "revision.txt", "release-context.json", "inputs-sha256.txt", "migration-head.txt",
    "readiness.json", "binding.txt", "acceptance.json", "benchmark.json", "benchmark.xml",
    "upgrade-recovery.json", "contracts.log", "tests.xml", "images.txt", "sentinelflow-image.tar.gz",
    "controlled-readiness.json", "controlled-binding.txt", "controlled-acceptance.json",
    "controlled-audit-counts.txt", "dependency-audit.json", "static-analysis.json",
}
WINDOWS_REQUIRED = {"windows.json", "readiness.json", "acceptance.json", "benchmark.json"}


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def verify_checksums(directory):
    """Verify every file in a flat, extracted evidence bundle."""
    matched = set()
    for line in (directory / "SHA256SUMS").read_text(encoding="ascii").splitlines():
        entry = re.fullmatch(r"([0-9a-f]{64})  (?:\./)?([A-Za-z0-9][A-Za-z0-9_.-]*)", line)
        _require(entry is not None, f"{directory}: invalid checksum entry")
        digest, name = entry.groups()
        file = directory / name
        _require(name != "SHA256SUMS" and name not in matched and file.is_file() and not file.is_symlink(),
                 f"{directory}: invalid, missing, or duplicate evidence file {name}")
        with file.open("rb") as stream:
            actual = file_digest(stream, "sha256").hexdigest()
        _require(actual == digest, f"{directory}: checksum mismatch for {name}")
        matched.add(name)
    _require(bool(matched) and matched == {path.name for path in directory.iterdir()} - {"SHA256SUMS"},
             f"{directory}: invalid manifest coverage")
    return matched


def _text(directory, name):
    return (directory / name).read_text(encoding="utf-8").strip()


def _json(directory, name):
    return json.loads(_text(directory, name))


def _acceptance(directory, name, revision, mode):
    report = _json(directory, name)
    access = report["investigation_access"]
    _require(report["revision"] == revision and report["application_version"] == __version__
             and report["functional_passed"] is True and access["mode"] == mode,
             f"{directory}: {name} did not pass for this revision and mode")
    if mode == "controlled":
        _require(access["anonymous_status"] == 401 and access["authorized_raw"] > 0,
                 f"{directory}: controlled investigation access checks did not pass")


def _benchmark(directory, revision, head):
    report = _json(directory, "benchmark.json")
    _require(report["code_sha"] == revision and report["migration_head"] == head and report["passed"] is True
             and report["passed_cases"] == report["total_cases"] >= 20
             and all(report["layers"][version]["passed"] is True for version in ("0.1", "0.1.1")),
             f"{directory}: benchmark did not pass both layers for this revision and database head")


def _dependency_key(name, version):
    return re.sub(r"[-_.]+", "-", name.lower()), version


def _security(directory, requirements):
    report = _json(directory, "dependency-audit.json")
    expected = {
        _dependency_key(*line.strip().split("==", 1))
        for line in requirements.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }
    dependencies = report["dependencies"]
    audited = {_dependency_key(item["name"], item["version"]) for item in dependencies
               if "skip_reason" not in item and isinstance(item.get("vulns"), list)}
    _require(bool(expected) and audited == expected, f"{directory}: incomplete dependency audit coverage")
    _require(not any(item.get("vulns") for item in dependencies), f"{directory}: unresolved dependency advisories")

    scan = _json(directory, "static-analysis.json")
    _require(not scan["errors"] and not scan["results"] and scan["metrics"]["_totals"]["loc"] > 0,
             f"{directory}: incomplete static analysis or high-severity findings")


def verify_release(revision, linux, windows, requirements):
    _require(re.fullmatch(REVISION_PATTERN, revision), "Provide the full Git release revision")
    for directory, required in ((linux, LINUX_REQUIRED), (windows, WINDOWS_REQUIRED)):
        missing = required - verify_checksums(directory)
        _require(not missing, f"{directory}: missing release evidence: {', '.join(sorted(missing))}")
        _require(_json(directory, "readiness.json")["status"] == "ready", f"{directory}: readiness failed")

    context = _json(linux, "release-context.json")
    _require(context["revision"] == _text(linux, "revision.txt") == revision
             and context["ref"] == "refs/heads/main" and context["event"] in {"push", "workflow_dispatch"}
             and str(context["run_id"]).isdigit(),
             "Linux evidence must come from a successful main branch run at the release revision")
    host = _json(windows, "windows.json")
    _require(host["revision"] == host["image_revision"] == revision, "Windows revision or image label mismatch")
    _require(host["windows_version"].startswith("Microsoft Windows")
             and host["docker_platform"].startswith("Docker Desktop / linux / ")
             and re.fullmatch(LOOPBACK, host["binding"]), "Windows Docker Desktop loopback verification failed")

    head = _text(linux, "migration-head.txt")
    recovery = _json(linux, "upgrade-recovery.json")
    _require(bool(head) and recovery["passed"] is True and recovery["candidate"] == revision
             and recovery["after"]["migration"] == head == host["migration_head"], "Database upgrade/head mismatch")
    _require(all(re.fullmatch(LOOPBACK, _text(linux, name)) for name in ("binding.txt", "controlled-binding.txt"))
             and _json(linux, "controlled-readiness.json")["status"] == "ready", "Linux loopback/readiness failed")
    for directory in (linux, windows):
        _acceptance(directory, "acceptance.json", revision, "local")
        _benchmark(directory, revision, head)
    _acceptance(linux, "controlled-acceptance.json", revision, "controlled")

    junit = _text(linux, "tests.xml")
    _require("<!" not in junit, "Linux test report contains unsupported XML declarations")
    # Decoding as UTF-8 and rejecting declarations excludes DTDs and entity declarations before parsing.
    suites = list(ElementTree.fromstring(junit).iter("testsuite"))  # nosec B314
    _require(sum(int(suite.get("tests", 0)) for suite in suites) > 0
             and not any(int(suite.get(key, 0)) for suite in suites for key in ("errors", "failures", "skipped")),
             "Linux test report contains no tests or has unsuccessful tests")
    _security(linux, requirements)
    return {"revision": revision, "migration_head": head, "linux_run_id": context["run_id"],
            "windows_docker": host["docker_platform"], "passed": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--linux", type=Path, required=True)
    parser.add_argument("--windows", type=Path, required=True)
    args = parser.parse_args()
    requirements = Path(__file__).resolve().parents[1] / "requirements.txt"
    try:
        report = verify_release(args.revision, args.linux, args.windows, requirements)
    except (KeyError, OSError, TypeError, ValueError, ElementTree.ParseError) as error:
        parser.exit(1, f"Release evidence rejected: {error}\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
