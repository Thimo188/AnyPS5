# libSceLibcInternal

## add Functional

- [_Stdout and _Stderr](../../../core/libs/prx/libSceLibcInternal/Forwards.cpp) (libSceLibcInternal, NIDs `2sWzhYqFH4E` and `H8AprKeZtNg`) lack a data-export alias mechanism in `libSceLibcInternal`. Their imports already bind globally to `libc.prx`'s standard-stream objects, so adding separate `FILE` instances here would duplicate the stream state rather than alias the existing objects. The firmware exports 0x1c8-byte `FILE` objects from its data section; bundled modules of PPSA20397 and PPSA03530 import them.
