# relinker

## add Functional

- [Page-zero alias at a fixed base](../../../core/relinker/elfpatcher/src/linux/LinuxElfPatcher.cpp) - the alias is a second private mapping of the same file bytes, so a write through one address does not appear at the other; whether the console enforces the segment's own flags on that page is unmeasured. `--linux-page-zero-alias` adds it when the executable's lowest `PT_LOAD` has `p_vaddr` 0 and the Linux output is rebased to a non-zero fixed base, matching the console, where such an image maps page 0 from itself (`sceKernelMmap(0, ..., MAP_FIXED)` returns `EINVAL`) and PPSA38500 stores through address 0 in its watchdog path without faulting. The alias stays opt-in because glibc's loader fails to start a fixed-base executable that carries a load at address 0 while `vm.mmap_min_addr` is non-zero (measured on Ubuntu 24.04). Windows keeps faulting there: a PE image cannot map below the allocation floor.
