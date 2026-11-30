# Licensing and third-party provenance

The project owner selected GNU GPL version 2 only (SPDX: GPL-2.0-only) for original EphimTrace code, build scripts and project documentation. See LICENSE. No proprietary component, paid feature gate or closed-source variant is introduced by this release.

Third-party materials retain their original terms; the project license does not replace them.

| Material | Status / source |
|---|---|
| src/bpf/vmlinux.h | Kernel BTF type declarations, introduced at a724b3ac7309491516497d70ef09a986bbe254ae. The commit describes a kernel BTF header. Exact generating kernel/build provenance was not recorded in that commit; owner must confirm generation source and applicable Linux notices before distribution. |
| libbpf | External build/runtime dependency; upstream dual LGPL-2.1-only OR BSD-2-Clause. Use distro package notices and inspect the exact installed headers/library. https://github.com/libbpf/libbpf |
| libc, Python, sudo, compiler and packaging tools | External system packages, not bundled as separate components. Their respective licenses apply. |
| tools/report_assets | Original HTML/CSS/vanilla JS/native SVG; no third-party JS runtime or CDN assets in the release viewer. |
| gui/vendor/three.min.js | Legacy experimental GUI only; embedded notice identifies Copyright 2010-2023 Three.js Authors, MIT, revision 160. https://github.com/mrdoob/three.js |
| gui/vendor/3d-force-graph.min.js | Legacy experimental GUI only. Upstream MIT; exact bundled revision, transitive components and required notices have not been fully audited. https://github.com/vasturiano/3d-force-graph |

The old gui/ tree is not used by the installed preview. It remains in repository history and checkout, but is excluded from the explicit corresponding-source release bundle and Debian package. Do not publish a full repository snapshot as the release source until historical third-party notices and tracked research artifacts are reviewed. This does not restrict access to original EphimTrace source.

The release candidate contains the full GPL text, this notice and the original project's corresponding-source archive (production source, build/install scripts, viewer and usage documentation). Publish that archive alongside the exact matching binary package and hashes, not merely a link to a moving branch. Retain upstream copyright and license notices where applicable. No final legal compliance certification is claimed; exact BTF provenance and any incorporated-source rights remain owner verification tasks.
