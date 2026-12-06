import json
from hashlib import sha256

import pytest

from scripts.verify_release_evidence import verify_checksums, verify_release


REVISION = "a" * 64
HEAD = "0012"
BINDING = "127.0.0.1:8000"


def write_bundle(folder, reports):
    folder.mkdir(exist_ok=True)
    for name, report in reports.items():
        data = json.dumps(report) if isinstance(report, dict) else report
        (folder / name).write_text(data, encoding="utf-8")
    (folder / "SHA256SUMS").write_text(
        "".join(f"{sha256(file.read_bytes()).hexdigest()}  ./{file.name}\n"
                for file in sorted(folder.iterdir()) if file.name != "SHA256SUMS"), encoding="utf-8",
    )


def test_rejects_tampered_or_unlisted_files(tmp_path):
    write_bundle(tmp_path, {"report.json": {"passed": True}})
    assert verify_checksums(tmp_path) == {"report.json"}
    (tmp_path / "unexpected.txt").touch()
    with pytest.raises(ValueError, match="manifest coverage"):
        verify_checksums(tmp_path)
    (tmp_path / "unexpected.txt").unlink()
    (tmp_path / "report.json").write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match="checksum mismatch"):
        verify_checksums(tmp_path)


def test_release_requires_main_and_windows_evidence_at_the_same_revision(tmp_path):
    linux, windows = tmp_path / "linux", tmp_path / "windows"
    context = {"revision": REVISION, "ref": "refs/heads/main", "event": "push", "run_id": "123"}
    acceptance = {"revision": REVISION, "application_version": "0.1.1", "functional_passed": True,
                  "investigation_access": {"mode": "local"}}
    benchmark = {"code_sha": REVISION, "migration_head": HEAD, "passed": True, "passed_cases": 20, "total_cases": 20,
                 "layers": {"0.1": {"passed": True}, "0.1.1": {"passed": True}}}
    packages = tmp_path / "requirements.txt"
    packages.write_text("Some_Package==1.2\n", encoding="ascii")
    linux_reports = {
        "release-context.json": context, "revision.txt": REVISION, "readiness.json": {"status": "ready"},
        "controlled-readiness.json": {"status": "ready"}, "binding.txt": BINDING, "controlled-binding.txt": BINDING,
        "migration-head.txt": HEAD, "acceptance.json": acceptance, "benchmark.json": benchmark,
        "controlled-acceptance.json": {**acceptance, "investigation_access": {
            "mode": "controlled", "anonymous_status": 401, "authorized_raw": 8,
        }},
        "upgrade-recovery.json": {"passed": True, "candidate": REVISION, "after": {"migration": HEAD}},
        "tests.xml": '<testsuites><testsuite tests="49" errors="0" failures="0" skipped="0"/></testsuites>',
        "dependency-audit.json": {"dependencies": [{"name": "some-package", "version": "1.2", "vulns": []}]},
        "static-analysis.json": {"errors": [], "results": [], "metrics": {"_totals": {"loc": 100}}},
        **dict.fromkeys(("inputs-sha256.txt", "contracts.log", "benchmark.xml", "images.txt",
                         "sentinelflow-image.tar.gz", "controlled-audit-counts.txt"), "synthetic test data"),
    }
    host = {"revision": REVISION, "image_revision": REVISION, "windows_version": "Microsoft Windows NT",
            "docker_platform": "Docker Desktop / linux / amd64", "migration_head": HEAD,
            "binding": "127.0.0.1:53108"}
    windows_reports = {"windows.json": host, "readiness.json": {"status": "ready"},
                       "acceptance.json": acceptance, "benchmark.json": benchmark}
    write_bundle(linux, linux_reports)
    write_bundle(windows, windows_reports)
    assert verify_release(REVISION, linux, windows, packages)["migration_head"] == HEAD

    host["revision"] = "b" * 64
    write_bundle(windows, windows_reports)
    with pytest.raises(ValueError, match="Windows revision"):
        verify_release(REVISION, linux, windows, packages)
    host["revision"] = REVISION
    write_bundle(windows, windows_reports)

    context["event"] = "pull_request"
    write_bundle(linux, linux_reports)
    with pytest.raises(ValueError, match="main branch"):
        verify_release(REVISION, linux, windows, packages)
    context["event"] = "push"
    linux_reports["dependency-audit.json"] = {"dependencies": []}
    write_bundle(linux, linux_reports)
    with pytest.raises(ValueError, match="dependency audit coverage"):
        verify_release(REVISION, linux, windows, packages)

    linux_reports["dependency-audit.json"] = {"dependencies": [
        {"name": "some-package", "version": "1.2", "vulns": []},
    ]}
    linux_reports["tests.xml"] = '<!DOCTYPE testsuite><testsuite tests="49"/>'
    write_bundle(linux, linux_reports)
    with pytest.raises(ValueError, match="unsupported XML declarations"):
        verify_release(REVISION, linux, windows, packages)
