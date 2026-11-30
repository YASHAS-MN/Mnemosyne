#!/usr/bin/env python3
"""Validate the actual local Debian candidate before installing it."""
import argparse
import hashlib
import io
import pathlib
import subprocess
import tarfile

PACKAGE = "mnemosyne-forensics_0.1.0_amd64.deb"
SOURCE = "mnemosyne-forensics_0.1.0_source.tar.gz"
SOURCE_REQUIRED = {"LICENSE", "THIRD_PARTY_NOTICES.md", "Makefile", "README.md", "RELEASE_ROADMAP.md",
    "src/bpf/monitor.bpf.c", "src/bpf/vmlinux.h", "src/user/loader.c",
    "src/user/replay.c", "src/user/provenance.c", "src/user/provenance.h", "src/user/evidence_io.h",
    "packaging/arch/PKGBUILD", "packaging/arch/README.md",
    "packaging/build-deb.sh", "packaging/check-deb.py", "packaging/copyright", "packaging/mnemosyne-forensics",
    "tools/mnemosyne.py", "tools/inference.py", "tools/report.py",
    "tools/report_assets/report.html", "tools/report_assets/style.css", "tools/report_assets/viewer.js",
    "docs/install.md", "docs/operations.md", "docs/report.md", "docs/release-notes.md"}
EXEC = {"usr/bin/mnemosyne-forensics", "usr/lib/mnemosyne-forensics/build/loader",
        "usr/lib/mnemosyne-forensics/build/replay"}
DATA = {"usr/lib/mnemosyne-forensics/build/monitor.bpf.o",
        *("usr/lib/mnemosyne-forensics/tools/" + n for n in
          ("mnemosyne.py", "inference.py", "report.py")),
        *("usr/lib/mnemosyne-forensics/tools/report_assets/" + n for n in
          ("report.html", "style.css", "viewer.js")),
        *("usr/share/doc/mnemosyne-forensics/" + n for n in
          ("README.md", "RELEASE_ROADMAP.md", "operations.md", "report.md",
           "install.md", "release-notes.md", "copyright", "build-info.txt", "LICENSE", "THIRD_PARTY_NOTICES.md"))}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def run(*args):
    return subprocess.check_output(args)


def members(package, flag):
    data = run("dpkg-deb", flag, str(package))
    result = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tf:
        for m in tf:
            name = m.name.removeprefix("./").rstrip("/")
            if name in ("", "."):
                continue
            require(not name.startswith("/") and ".." not in pathlib.PurePosixPath(name).parts,
                    "Unsafe archive path: " + name)
            require(name not in result, "Duplicate archive entry: " + name)
            require(m.uid == 0 and m.gid == 0, "Non-root archive ownership: " + name)
            require(m.isdir() or m.isfile(), "Unexpected archive type: " + name)
            require((m.mode & 0o7022) == 0, "Unsafe permissions: " + name)
            result[name] = m
    return result


def check(folder):
    package = folder / PACKAGE
    expected = {}
    for line in (folder / "SHA256SUMS").read_text().splitlines():
        digest, name = line.split("  ", 1)
        require(name in (PACKAGE, SOURCE, "BUILD-INFO.txt") and name not in expected,
                "Unexpected or duplicate hash entry")
        expected[name] = digest
    require(set(expected) == {PACKAGE, SOURCE, "BUILD-INFO.txt"}, "Missing expected hash")
    for name, digest in expected.items():
        actual = hashlib.sha256((folder / name).read_bytes()).hexdigest()
        require(actual == digest, "Hash mismatch: " + name)
    # Check the explicit corresponding-source inventory and its commit
    # identifier (git archive writes the commit in the global PAX header).
    with tarfile.open(folder / SOURCE, "r:gz") as tf:
        prefix = "mnemosyne-0.1.0/"
        names = set()
        for m in tf:
            require(m.isdir() or m.isfile(), "Unexpected source archive type")
            if m.isdir():
                continue
            require(m.name.startswith(prefix), "Unexpected source archive prefix")
            name = m.name[len(prefix):]
            require(name not in names and ".." not in pathlib.PurePosixPath(name).parts,
                    "Duplicate or unsafe source path")
            names.add(name)
        require(names == SOURCE_REQUIRED, "Corresponding-source inventory mismatch: " +
                str(sorted(names ^ SOURCE_REQUIRED)))
        info = (folder / "BUILD-INFO.txt").read_text()
        commit = next((line.split("=", 1)[1] for line in info.splitlines()
                       if line.startswith("source_commit=")), "")
        require(bool(commit) and tf.pax_headers.get("comment") == commit,
                "Source archive commit does not match build metadata")
    field = lambda key: run("dpkg-deb", "-f", str(package), key).decode().strip()
    require(field("Package") == "mnemosyne-forensics", "Wrong package name")
    require(field("Version") == "0.1.0", "Wrong version")
    require(field("Architecture") == "amd64", "Wrong architecture")
    deps = field("Depends")
    require(all(x in deps for x in ("python3 (>= 3.10)", "sudo", "libc6", "libbpf")),
            "Missing required dependencies: " + deps)
    files = members(package, "--fsys-tarfile")
    actual = {p for p,m in files.items() if m.isfile()}
    require(actual == EXEC | DATA,
            "Package contents differ from the explicit runtime/doc allowlist; "
            f"missing={sorted((EXEC | DATA) - actual)}, unexpected={sorted(actual - (EXEC | DATA))}")
    dirs = {str(parent) for name in EXEC | DATA
            for parent in pathlib.PurePosixPath(name).parents if str(parent) != "."}
    require({p for p,m in files.items() if m.isdir()} == dirs,
            "Unexpected or missing directories")
    for name,m in files.items():
        mode = 0o755 if m.isdir() or name in EXEC else 0o644
        require(m.mode == mode, "Unexpected mode: " + name)
    control = members(package, "--ctrl-tarfile")
    require(set(control) == {"control"}, "Unexpected control files/maintainer scripts")
    info = (folder / "BUILD-INFO.txt").read_text()
    require("source_commit=" in info and "runtime_dependencies=" in info,
            "Missing build provenance")
    print("PASS: package hashes, metadata, dependencies, exact contents, root ownership, permissions")
    print("PASS: corresponding-source inventory and source commit")
    print("PASS: no evidence, service units, or maintainer scripts in package")
    print("Depends:", deps)
    print(info, end="")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=pathlib.Path)
    try:
        check(parser.parse_args().candidate)
    except (ValueError, OSError, subprocess.SubprocessError, tarfile.TarError) as exc:
        parser.exit(1, f"FAIL: {exc}\n")
