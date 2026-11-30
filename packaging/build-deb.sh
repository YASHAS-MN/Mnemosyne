#!/usr/bin/env bash
# Local validation package. Build only from reviewed, committed source.
set -euo pipefail
umask 077
export LC_ALL=C TZ=UTC
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
[[ $EUID != 0 ]] || die "Build as a normal user, not root."
[[ $# == 0 ]] || die "Usage: bash packaging/build-deb.sh"
root=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$root"
for tool in git make gcc clang-16 pkg-config dpkg-deb dpkg-shlibdeps dpkg-architecture tar gzip sha256sum python3; do
    command -v "$tool" >/dev/null || die "Missing build tool: $tool"
done
[[ $(uname -s) == Linux && $(dpkg-architecture -qDEB_HOST_ARCH) == amd64 && $(uname -m) == x86_64 ]] ||
    die "Only Linux amd64 is supported by this package."
[[ $(git rev-parse --show-toplevel) == "$root" ]] || die "Use the repository checkout."
[[ -z $(git status --porcelain --untracked-files=no) ]] || die "Commit tracked changes before packaging."
pkg-config --exists libbpf || die "Install libbpf development headers."
commit=$(git rev-parse HEAD)
short=$(git rev-parse --short=12 HEAD)
export SOURCE_DATE_EPOCH
SOURCE_DATE_EPOCH=$(git show -s --format=%ct "$commit")
mkdir -p "$root/dist"
output=$(mktemp -d "$root/dist/candidate-$short.XXXXXXXX")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/source" "$work/pkg"
git archive --format=tar "$commit" | tar -xf - -C "$work/source"
cd "$work/source"
# Independent of ignored/stale local artifacts or caller flags.
unset CC CLANG CFLAGS BPF_CFLAGS LIBBPF_CFLAGS LIBBPF_LIBS MAKEFLAGS MFLAGS GNUMAKEFLAGS
make CC=gcc CLANG=clang-16 \
    "BPF_CFLAGS=-O2 -g -target bpf -D__TARGET_ARCH_x86 -I src/bpf -I/usr/include/x86_64-linux-gnu -I/usr/include -fdebug-prefix-map=$work/source=/usr/src/mnemosyne" \
    build/monitor.bpf.o build/loader build/replay
stage="$work/pkg"
runtime="$stage/usr/lib/mnemosyne-forensics"
doc="$stage/usr/share/doc/mnemosyne-forensics"
install -d -m 0755 "$runtime/build" "$runtime/tools/report_assets" "$stage/usr/bin" "$doc" "$stage/DEBIAN"
install -m 0755 build/loader build/replay "$runtime/build/"
install -m 0644 build/monitor.bpf.o "$runtime/build/"
install -m 0644 tools/mnemosyne.py tools/inference.py tools/report.py "$runtime/tools/"
install -m 0644 tools/report_assets/report.html tools/report_assets/style.css tools/report_assets/viewer.js "$runtime/tools/report_assets/"
install -m 0755 packaging/mnemosyne-forensics "$stage/usr/bin/mnemosyne-forensics"
install -m 0644 README.md RELEASE_ROADMAP.md docs/operations.md docs/report.md docs/install.md docs/release-notes.md "$doc/"
install -m 0644 packaging/copyright "$doc/copyright"
install -m 0644 LICENSE THIRD_PARTY_NOTICES.md "$doc/"
# dpkg-shlibdeps computes actual minimum versions on the build host.
mkdir -p debian
cat > debian/control <<'CONTROL'
Source: mnemosyne-forensics
Section: utils
Priority: optional
Maintainer: MNEMOSYNE project <noreply@github.com>

Package: mnemosyne-forensics
Architecture: amd64
Description: Linux forensic readiness research preview
CONTROL
deps=$(dpkg-shlibdeps -O -e"$runtime/build/loader" -e"$runtime/build/replay")
[[ $deps == shlibs:Depends=* ]] || die "Unable to derive shared-library dependencies."
deps=$(printf '%s' "$deps" | sed 's/^shlibs:Depends=//')
[[ -n $deps ]] || die "No shared-library dependencies returned."
cat > "$stage/DEBIAN/control" <<CONTROL
Package: mnemosyne-forensics
Version: 0.1.0
Section: utils
Priority: optional
Architecture: amd64
Maintainer: MNEMOSYNE project <noreply@github.com>
Depends: python3 (>= 3.10), sudo, $deps
Description: Linux forensic readiness research preview
 Collect supported ephemeral execution activity and reconstruct
 evidence-linked findings in a portable offline HTML report.
CONTROL
{
    printf 'source_commit=%s\nsource_date_epoch=%s\n' "$commit" "$SOURCE_DATE_EPOCH"
    printf 'build_kernel=%s\narchitecture=%s\n' "$(uname -r)" "$(uname -m)"
    printf 'gcc=%s\nclang=%s\nlibbpf=%s\n' "$(gcc -dumpfullversion)" "$(clang-16 --version | sed -n '1p')" "$(pkg-config --modversion libbpf)"
    printf 'dpkg=%s\nruntime_dependencies=%s\n' "$(dpkg-deb --version | sed -n '1p')" "$deps"
    printf 'release_status=GPL-2.0-only project; local qualification candidate\n'
} > "$doc/build-info.txt"
chmod 0644 "$doc/build-info.txt" "$stage/DEBIAN/control"
find "$stage" -type d -exec chmod 0755 {} +
find "$stage" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
deb="$output/mnemosyne-forensics_0.1.0_amd64.deb"
dpkg-deb --root-owner-group --build "$stage" "$deb"
cp "$doc/build-info.txt" "$output/BUILD-INFO.txt"
# Explicit corresponding-source scope: all inputs to the production build,
# installed Python/viewer and packaging scripts. Exclude legacy GUI bundles
# and tracked research artifacts, which are not inputs to the shipped product.
source_archive="$output/mnemosyne-forensics_0.1.0_source.tar.gz"
git -C "$root" archive --format=tar --prefix=mnemosyne-0.1.0/ "$commit" \
    LICENSE THIRD_PARTY_NOTICES.md Makefile README.md RELEASE_ROADMAP.md \
    src packaging tools/mnemosyne.py tools/inference.py tools/report.py tools/report_assets \
    docs/install.md docs/operations.md docs/report.md docs/release-notes.md | gzip -n > "$source_archive"
chmod 0600 "$deb" "$output/BUILD-INFO.txt" "$source_archive"
(cd "$output" && sha256sum mnemosyne-forensics_0.1.0_amd64.deb mnemosyne-forensics_0.1.0_source.tar.gz BUILD-INFO.txt > SHA256SUMS)
python3 packaging/check-deb.py "$output"
printf '\nCandidate: %s\n' "$output"
printf 'Local qualification only; do not publish before final release approval and third-party provenance verification.\n'
