# Licensing and third-party provenance

The project owner selected GNU GPL version 2 only (SPDX: GPL-2.0-only) for original MNEMOSYNE code, build scripts and project documentation. See LICENSE. No proprietary component, paid feature gate or closed-source variant is introduced by this release.

Third-party materials retain their original terms; the project license does not replace them.

| Material | Status / source |
|---|---|
| src/bpf/vmlinux.h | Kernel BTF type declarations, introduced at a724b3ac7309491516497d70ef09a986bbe254ae. The commit describes a kernel BTF header. The original commit did not record generation provenance. A reproducible generating input has now been identified; see the supplemental v0.1.0 record below. |
| libbpf | External build/runtime dependency; upstream dual LGPL-2.1-only OR BSD-2-Clause. Use distro package notices and inspect the exact installed headers/library. https://github.com/libbpf/libbpf |
| libc, Python, sudo, compiler and packaging tools | External system packages, not bundled as separate components. Their respective licenses apply. |
| tools/report_assets | Original HTML/CSS/vanilla JS/native SVG; no third-party JS runtime or CDN assets in the release viewer. |
| gui/vendor/three.min.js | Legacy experimental GUI only; embedded notice identifies Copyright 2010-2023 Three.js Authors, MIT, revision 160. https://github.com/mrdoob/three.js |
| gui/vendor/3d-force-graph.min.js | Legacy experimental GUI only. Upstream MIT; exact bundled revision, transitive components and required notices have not been fully audited. https://github.com/vasturiano/3d-force-graph |

The old gui/ tree is not used by the installed preview. It has been removed from the current source tree; prior commits retain the historical material. It is excluded from the corresponding-source release bundle and Debian package. Historical commits retain their original terms; unresolved vendor notices are not a dependency of the current release. This does not restrict access to original MNEMOSYNE source.

The release candidate contains the full GPL text, this notice and the original project's corresponding-source archive (production source, build/install scripts, viewer and usage documentation). Publish that archive alongside the exact matching binary package and hashes, not merely a link to a moving branch. Retain upstream copyright and license notices where applicable. No final legal compliance certification is claimed. The recovered BTF source and distribution copyright notice are recorded below; individual incorporated-source terms remain applicable.


## Supplemental v0.1.0 BTF provenance record

Recorded 2026-12-01 from operator-provided command output. Applies to the immutable release source commit `a7f6a6cf5fab18da2b1347c218f87eb562e971de`, tag v0.1.0, and the identical header originally introduced in `a724b3ac7309491516497d70ef09a986bbe254ae`.

| Property | Recorded value |
|---|---|
| Running kernel used for reproduction | 7.0.0-42-generic, x86_64, Linux Mint |
| Ubuntu binary package queried | linux-modules-7.0.0-42-generic |
| Binary package version | 7.0.0-42.42~24.04.1 |
| Ubuntu source package | linux-hwe-7.0 |
| Source version | 7.0.0-42.42~24.04.1 |
| Generator | bpftool v7.7.0, libbpf v1.7 |
| Raw /sys/kernel/btf/vmlinux SHA-256 | 7fb0c2591509596bb9edad8718e210655d0db4a7d65662feff5a886682f55490 |
| Generated and released vmlinux.h SHA-256 | 94df4126bd1ab34e1b5dd317790da7d3c4fa57c18234f30e075d1bd39c26b54b |

Reproduction command on the identified running kernel:

```sh
bpftool btf dump file /sys/kernel/btf/vmlinux format c | sha256sum
git show v0.1.0:src/bpf/vmlinux.h | sha256sum
```

The two hashes matched exactly. The original historical shell invocation was not recovered; this establishes a reproducible generation source, not a claim that the historical invocation was independently witnessed. The 7.0.0-44-generic comparison was a different kernel and did not match. No released source, header, binary or tag has been changed by this record.

Ubuntu source package locator: https://launchpad.net/ubuntu/+source/linux-hwe-7.0/7.0.0-42.42~24.04.1 (constructed from the recorded package identity; remote availability not independently verified). Upstream: https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/ . The Ubuntu package copyright notice identifies upstream Linux git as its source. Retain the applicable source-file notices and license terms; the package-level copyright notice is not a per-declaration license audit.

### Distribution copyright notice

Transcribed from the operator's installed `/usr/share/doc/linux-modules-7.0.0-42-generic/copyright`:

```
This is the Ubuntu prepackaged version of the Linux kernel.
Linux was written by Linus Torvalds <Linus.Torvalds@cs.Helsinki.FI>
and others.

This package was put together by the Ubuntu Kernel Team, from
sources retrieved from upstream linux git.
The sources may be found at most Linux ftp sites, including
ftp://ftp.kernel.org/pub/linux/kernel/

This package is currently maintained by the
Ubuntu Kernel Team <ubuntu-kernel@lists.ubuntu.com>

Linux is copyrighted by Linus Torvalds and others.

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; version 2 dated June, 1991.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License for more details.

   You should have received a copy of the GNU General Public License
   along with this program; if not, write to the Free Software
   Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA  02110-1301  USA

On Ubuntu Linux systems, the complete text of the GNU General
Public License v2 can be found in `/usr/share/common-licenses/GPL-2'.
```

The project includes the full GPL v2 text in LICENSE. This supplemental record supersedes the missing-origin statement in the immutable v0.1.0 bundled notices, without changing the corresponding-source archive or package hashes. Distribute a copy of this updated notice alongside both binary packages. It does not constitute legal certification.
