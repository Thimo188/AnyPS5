# libSceIcu

## add Functional

- [ures_resetIterator](../../../core/libs/prx/libSceIcu/ResourceCount.cpp) resets the guest bundle index at offset 188 to `-1`, as in [ICU 68.2](https://github.com/unicode-org/icu/blob/84e1f26ea77152936e70d53178a816dbfbf69989/icu4c/source/common/uresbund.cpp). The [PS5 3.20 inventory](https://github.com/DNNDHH/PS5-3.20_Libs/blob/b2a77c09cd71c01f34c790cfbe98c751a13262ad/libSceIcu.c) lists NID `GYTAGzLGs+Y`. Null is a no-op and an unwritable index throws. Closes when: the ABI and behavior are verified on console.
