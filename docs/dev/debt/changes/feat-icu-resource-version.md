# libSceIcu

## add Functional

- [ures_getVersion](../../../core/libs/prx/libSceIcu/ResourceCount.cpp) has unverified console behavior. The [PS5 3.20 inventory](https://github.com/DNNDHH/PS5-3.20_Libs/blob/b2a77c09cd71c01f34c790cfbe98c751a13262ad/libSceIcu.c) lists NID `7wGcSRiXMG0`. The getter reads ICU 68.2 guest bundle records and parses four bytes through pinned ICU 78.1. It uses an existing cached version or reads the `Version` resource and its fallback without populating the cache. Alias resolution throws. Closes when: bundle alias and version-cache behavior are available and compared with the console.
