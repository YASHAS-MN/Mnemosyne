#!/usr/bin/env python3
"""Bounded manual case operations; only the capture child and handoff use sudo."""
import argparse
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import stat
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
LOADER = ROOT / "build/loader"
REPLAY = ROOT / "build/replay"
BPF = ROOT / "build/monitor.bpf.o"
QUALIFIED_KERNEL = "7.0.0-44-generic"
MIB = 1024 * 1024
HEADROOM = 16 * MIB


class OperationError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise OperationError(message)


def valid_evidence_path(path):
    # Restrict to printable ASCII to remain compatible with the frozen
    # manifest and summary JSON writers and the 255-byte evidence path limit.
    raw = os.fsencode(path)
    require(0 < len(raw) <= 255 and all(32 <= b < 127 and b not in (34, 92) for b in raw),
            "Evidence path must be <=255 bytes, printable ASCII, without quotes or backslashes.")


def private_dir(path, create=False):
    path = Path(os.path.abspath(os.path.expanduser(str(path))))
    if create:
        path.mkdir(mode=0o700, exist_ok=True)
    st = path.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid()
            and (st.st_mode & 0o077) == 0,
            f"Directory must be a real, private directory owned by you: {path}")
    require(path.resolve() == path, f"Symlinked directory paths are not supported: {path}")
    return path


def private_file(path, owners=None):
    st = path.lstat()
    if owners is None:
        owners = (os.getuid(),)
    require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1
            and st.st_uid in owners and (st.st_mode & 0o077) == 0,
            f"Expected private, singly linked regular file: {path}")
    return st


@contextlib.contextmanager
def case_lock(case):
    fd = os.open(case, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise OperationError("Case is busy (capture or analysis already running).") from exc
        yield
    finally:
        os.close(fd)


def write_receipt(path, payload):
    with path.open("x", encoding="utf-8") as out:
        json.dump(payload, out, indent=2)
        out.write("\n")


def digest(path):
    with path.open("rb") as inp:
        h = hashlib.sha256()
        for chunk in iter(lambda: inp.read(MIB), b""):
            h.update(chunk)
    return h.hexdigest()


def input_hashes(case):
    paths = [case / "session.evid", case / "session.evid.manifest"]
    for p in paths:
        private_file(p)
    return {p.name: digest(p) for p in paths}


def check_disk(case, max_bytes):
    free = shutil.disk_usage(case).free
    require(free >= max_bytes + HEADROOM,
            f"Insufficient free disk space: need evidence cap plus {HEADROOM // MIB} MiB headroom.")


def binary_check(path):
    require(path.is_file() and os.access(path, os.X_OK), f"Build required: {path}")
    result = subprocess.run([str(path), "--help"], cwd=ROOT,
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                            text=True, timeout=10)
    require(result.returncode == 0, f"Binary startup failed: {path}: {result.stderr.strip()}")


def preflight(allow_untested=False):
    require(platform.system() == "Linux" and platform.machine() == "x86_64",
            "Capture preview supports Linux x86_64 only.")
    require(Path("/sys/kernel/btf/vmlinux").is_file(), "Kernel BTF is unavailable.")
    require(Path("/sys/devices/system/cpu/online").is_file(), "CPU sysfs is unavailable.")
    require(shutil.which("sudo") is not None, "sudo is required for collection.")
    kernel = platform.release()
    require(kernel == QUALIFIED_KERNEL or allow_untested,
            f"Kernel {kernel} is unqualified. Use --allow-untested-kernel to explicitly experiment.")
    if kernel != QUALIFIED_KERNEL:
        print(f"WARNING: unqualified kernel {kernel}; attachment is not guaranteed.", file=sys.stderr)
    require(BPF.is_file(), f"Build required: {BPF}")
    binary_check(LOADER)
    binary_check(REPLAY)
    print(f"Preflight OK: {kernel}, {platform.machine()}; actual attachment checked by loader.", flush=True)


def foreground_capture(argv):
    # The terminal delivers Ctrl+C to the foreground sudo command/collector.
    # Keep the wrapper alive to wait for finalization and ownership handoff.
    old = signal.signal(signal.SIGINT, lambda *_: None)
    try:
        proc = subprocess.Popen(argv, cwd=ROOT)
        return proc.wait()
    finally:
        signal.signal(signal.SIGINT, old)


def handoff(case):
    # This is a trusted operator's newly created private directory, not an
    # attacker-writable import location. Never recursively chown anything.
    paths = [case / "session.evid", case / "session.evid.manifest"]
    for p in paths:
        if not os.path.lexists(p):
            continue
        st = private_file(p, (0, os.getuid()))
        if st.st_uid == 0:
            subprocess.run(["sudo", "--", "chown", "--no-dereference",
                            f"{os.getuid()}:{os.getgid()}", str(p)], check=True)
        private_file(p)
    return all(p.is_file() for p in paths)


def capture(args):
    preflight(args.allow_untested_kernel)
    parent = private_dir(args.cases, create=True)
    cap = args.max_mib * MIB
    check_disk(parent, cap)
    # Validate the generated path shape before creating anything or invoking sudo.
    valid_evidence_path(parent / "case-XXXXXXXX" / "session.evid")
    case = Path(tempfile.mkdtemp(prefix="case-", dir=parent))
    with case_lock(case):
        evid = case / "session.evid"
        valid_evidence_path(evid)
        print(f"Case: {case}", flush=True)
        print(f"System-wide capture, evidence cap {args.max_mib} MiB. "
              "Wait for monitoring message; Ctrl+C to finalize. "
              "Cap is not automatic stop/rotation.", flush=True)
        cmd = ["sudo", "--", str(LOADER), "--ring-buffer-mb", str(args.ring_mib),
               "--max-bytes", str(cap), "--output", str(evid)]
        # Prevent inherited MNEMOSYNE environment overrides.
        for key in ("EPHIM_RING_BUFFER_MB", "EPHIM_LOW_MEMORY", "EPHIM_QUIET"):
            os.environ.pop(key, None)
        rc = foreground_capture(cmd)
        complete = False
        error = None
        try:
            complete = handoff(case)
        except (OSError, OperationError, subprocess.SubprocessError) as exc:
            error = str(exc)
        write_receipt(case / "capture.json", {
            "collector_exit": rc, "files_handed_off": complete,
            "handoff_error": error, "max_evidence_bytes": cap,
            "ring_buffer_mib": args.ring_mib, "kernel": platform.release(),
        })
        print(f"Preserved case: {case}", flush=True)
        if rc or not complete or error:
            print(f"Capture not accepted: collector exit={rc}, handoff={complete}, error={error}. "
                  "Keep artifacts; inspect collector output.", file=sys.stderr)
            return 1
        print("Collector exited normally; use analyze for integrity and loss verification.")
        return 0


def analyze(args):
    binary_check(REPLAY)
    case = private_dir(args.case)
    valid_evidence_path(case / "session.evid")
    with case_lock(case):
        before = input_hashes(case)
        out = Path(tempfile.mkdtemp(prefix="analysis-", dir=case))
        print(f"Analysis: {out}", flush=True)
        cmd = [str(REPLAY), str(case / "session.evid"), "--strict",
               "--incoming", "--summary-json", str(out / "summary.json"),
               "--timeline", str(out / "timeline.md")]
        if args.pid or args.token:
            cmd += ["--filtered-dot", str(out / "graph.dot"),
                    "--filtered-json", str(out / "graph.json")]
            if args.pid:
                cmd += ["--filter-pid", str(args.pid)]
            if args.token:
                cmd += ["--filter-token", str(args.token)]
        else:
            cmd += ["--dot", str(out / "graph.dot"), "--json", str(out / "graph.json")]
        rc = subprocess.run(cmd, cwd=ROOT).returncode
        unchanged = before == input_hashes(case)
        write_receipt(out / "analysis.json", {
            "replay_exit": rc, "input_sha256": before, "inputs_unchanged": unchanged,
            "pid": args.pid, "token": args.token,
        })
        require(unchanged, "Evidence or manifest changed during analysis; do not trust exports.")
        if rc:
            print(f"Strict replay failed ({rc}); retain diagnostic output, do not use graph.", file=sys.stderr)
            return 1
        summary_path = out / "summary.json"
        private_file(summary_path)
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        require(isinstance(summary, dict) and summary.get("status") == "OK" and summary.get("manifest_verified") is True
                and summary.get("persistence_verified") is True,
                "Replay summary does not establish verified persistence.")
        for name in ("graph.dot", "graph.json", "timeline.md"):
            private_file(out / name)
        if summary.get("telemetry_loss_free") is not True:
            print("Verified reconstruction with reported loss or unknown completeness; inspect summary.",
                  file=sys.stderr)
            return 2
        print("Verified reconstruction; original hashes unchanged; zero reported instrumented losses.")
        return 0


def bounded_int(low, high):
    def parse(s):
        if not s.isascii() or not s.isdecimal() or len(s) > 20:
            raise argparse.ArgumentTypeError("Expected unsigned decimal integer.")
        n = int(s)
        if not low <= n <= high:
            raise argparse.ArgumentTypeError(f"Expected {low}..{high}.")
        return n
    return parse


def parser():
    p = argparse.ArgumentParser(prog="mnemosyne-forensics", description=__doc__)
    p.add_argument("--version", action="version", version="MNEMOSYNE 0.1.0 (research preview)")
    sub = p.add_subparsers(dest="command", required=True)
    d = sub.add_parser("doctor", help="Check local capture prerequisites")
    c = sub.add_parser("capture", help="Create a new private case and collect in foreground")
    for x in (d, c):
        x.add_argument("--allow-untested-kernel", action="store_true")
    c.add_argument("--cases", type=Path, default=Path.home() / "mnemosyne-cases")
    c.add_argument("--max-mib", type=bounded_int(1, 1024), default=256)
    c.add_argument("--ring-mib", type=int, choices=[1,2,4,8,16,32,64,128,256,512,1024], default=64)
    a = sub.add_parser("analyze", help="Strict offline replay into a fresh analysis directory")
    a.add_argument("case", type=Path)
    a.add_argument("--pid", type=bounded_int(1, 2**32-1))
    a.add_argument("--token", type=bounded_int(1, 2**64-1))
    r = sub.add_parser("report", help="Fresh strict replay and portable offline report")
    r.add_argument("source", type=Path, help="Private case or prior analysis directory")
    return p


def main():
    args = parser().parse_args()
    try:
        require(os.getuid() != 0 and os.geteuid() == os.getuid(),
                "Run as your normal account, not sudo.")
        os.umask(0o077)
        if args.command == "doctor":
            preflight(args.allow_untested_kernel)
            return 0
        if args.command == "report":
            import report
            return report.report(args, sys.modules[__name__])
        return capture(args) if args.command == "capture" else analyze(args)
    except (OperationError, OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Interrupted; existing artifacts retained.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
