# Arch local qualification — v0.1.0

This PKGBUILD builds the exact published v0.1.0 corresponding-source asset, pinned by SHA-256 and release commit a7f6a6cf5fab18da2b1347c218f87eb562e971de. It does not regenerate vmlinux.h or certify Arch compatibility. Do not publish the Arch binary while BTF provenance remains unresolved.

On an up-to-date Arch x86_64 host, install base-devel and git using pacman. In this directory, as a normal user, run makepkg -s. Inspect pacman -Qip and -Qlp and install the resulting package using sudo pacman -U <package-path>. Do not use partial upgrades. Stripping is disabled to preserve BTF/CO-RE metadata. Record the package SHA256 and installed /usr/share/doc/mnemosyne-forensics/build-info.txt. Retain this PKGBUILD alongside the matching source archive if distributing a future qualified build.

Run mnemosyne-forensics doctor --allow-untested-kernel, then mnemosyne-forensics capture --allow-untested-kernel. Wait for full attachment before exercising the existing benign test_m2_exec and test_m2_unlinked_exec workloads from the v0.1.0 Git tag. Stop with Ctrl+C and run report on the exact case path. Verify hashes and reconcile findings against workload identities. A preflight pass alone is not qualification. No new kernel is implicitly marked qualified. Remove using sudo pacman -R mnemosyne-forensics; operator evidence remains outside the package.
