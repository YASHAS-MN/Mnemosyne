# Install and remove the v0.1 research preview

Local qualification candidate only; public distribution remains subject to
third-party provenance verification and final Gate E approval. Package is for Debian-family
amd64 systems; native capture was qualified only on Linux Mint x86_64
kernel 7.0.0-44-generic. Do not assume other distributions/kernels work.

## Build

From a trusted, committed checkout, as a normal user:

```sh
sudo apt install git make gcc clang-16 libbpf-dev libelf-dev zlib1g-dev pkg-config dpkg-dev python3
bash packaging/build-deb.sh
```

Compiler packages must be available for the local distribution. The script
archives the exact HEAD commit, builds three production artifacts in a fresh
temporary directory and creates a new private dist/candidate-* directory.
Tracked changes must be committed; untracked files and previous build outputs
are excluded. Build information records compiler, libbpf, kernel, source
commit and computed runtime shared-library dependencies. Build timestamps
are normalized to the commit timestamp; bitwise reproducibility across
different toolchains has not been established.

The candidate includes the matching `mnemosyne-forensics_0.1.0_source.tar.gz`, GPL-2.0-only license text and third-party notices. To inspect or compile the corresponding source independently, extract that archive into a new directory and run `make build/monitor.bpf.o build/loader build/replay` from its root. The Debian package builder itself uses a committed Git checkout, as above. Publish the matching source archive with the binary and hashes when the candidate is approved.

## Verify and install

Use the exact candidate directory printed by the build:

```sh
cd /absolute/path/to/dist/candidate-XXXXXXXX
sha256sum -c SHA256SUMS
dpkg-deb -I mnemosyne-forensics_0.1.0_amd64.deb
dpkg-deb -c mnemosyne-forensics_0.1.0_amd64.deb
sudo apt install ./mnemosyne-forensics_0.1.0_amd64.deb
```

Only install a trusted reviewed package: installation grants root ownership
and the collector subsequently runs with root privileges. Checksums detect
changes against a trusted reference, not malicious packages. There are no
maintainer scripts, service units or automatic capture. No compiler is
required on the installed host; runtime dependencies are declared.

```sh
mnemosyne-forensics --version
mnemosyne-forensics doctor
mnemosyne-forensics capture --max-mib 256
# Wait for Monitoring, then Ctrl+C when done.
mnemosyne-forensics analyze ~/mnemosyne-cases/case-XXXXXXXX
mnemosyne-forensics report ~/mnemosyne-cases/case-XXXXXXXX
```

Replace the placeholder with the exact printed case path. Report performs
its own strict replay, so a separate analyze is optional. Open the printed
report.html using a browser, and run sha256sum -c SHA256SUMS in the report
directory. Run the installed CLI as your normal account, not sudo; the
wrapper invokes sudo for capture and evidence ownership handoff only.
Installed runtime is under /usr/lib/mnemosyne-forensics; the collector uses that
root-owned directory as its working directory. Documentation is under
/usr/share/doc/mnemosyne-forensics. Other kernels need explicit
--allow-untested-kernel for doctor/capture. See operations.md and report.md
for safety, storage and interpretation limits.

## Remove

Stop any foreground collector normally before uninstalling.

```sh
sudo apt remove mnemosyne-forensics
```

The package manager removes the command and installed runtime/docs, not
the operator's evidence, reports, source checkout or generated packages.
No evidence deletion or automatic dependency removal is performed by
MNEMOSYNE. Retain sensitive evidence and its sidecar privately.

## Local Gate D acceptance

Verify package hashes, root-owned archive entries, dependency metadata,
installed CLI help/version/doctor, offline report from the retained native
case, derived hashes, and package removal preserving the original evidence
and reports. Fresh installed capture, workload truth and final release
qualification are Gate E. Do not publish the candidate.

## Migration from EphimTrace

The package and command have been renamed. Remove the old ephimtrace package before installing MNEMOSYNE. Existing evidence does not need conversion or movement: use `mnemosyne-forensics report ~/ephimtrace-cases/case-XXXXXXXX`. No automatic migration or deletion is performed.

The Debian package and installed command are `mnemosyne-forensics` to avoid colliding with the unrelated distribution package `mnemosyne` (a flashcard program). Do not install or remove that unrelated package as part of this workflow.
