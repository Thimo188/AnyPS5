# libSceLibcInternal

## add Functional

- [_Stdout and _Stderr](../../../core/libs/prx/libSceLibcInternal/Forwards.cpp) (libSceLibcInternal, NIDs `2sWzhYqFH4E` and `H8AprKeZtNg`) are 0x1c8-byte FILE objects in the firmware module's data, imported from `libSceLibcInternal` by bundled modules of PPSA20397 (`libScePfs.prx`) and PPSA03530 (`libScePfs.prx` and `libc.prx` registries). The relinker resolves the NIDs globally to `libc.prx`'s `_Stdout`/`_Stderr` objects today, so the imports bind; mirroring them here would need a data-export alias to the libc objects rather than a second FILE instance, and no such mechanism exists
