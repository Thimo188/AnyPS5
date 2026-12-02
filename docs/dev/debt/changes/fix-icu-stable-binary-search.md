# libSceIcu

## add Functional

- [uprv_stableBinarySearch](../../../core/libs/prx/libSceIcu/ArraySearch.cpp) has no console ABI or behavior verification. It follows ICU 68.2's [uarrsort.cpp](https://github.com/unicode-org/icu/blob/84e1f26ea77152936e70d53178a816dbfbf69989/icu4c/source/common/uarrsort.cpp), with the same nine-element threshold, the same last-occurrence rule for equal items and the same complement for absent items. It calls the guest comparator directly, as libc's `qsort` does. A null comparator for nonempty input throws; midpoint and byte-offset arithmetic avoid signed overflow. Closes when: compared with the console.
