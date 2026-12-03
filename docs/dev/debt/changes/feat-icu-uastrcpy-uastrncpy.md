# libSceIcu

## change [Default-converter string copy helpers]

- [Default-converter string copy helpers](../../../core/libs/prx/libSceIcu/Invariant.cpp) have no console default-converter, ABI or argument-handling verification. `u_uastrcpy` and `u_uastrncpy` decode with ICU's default converter; `u_austrcpy` and `u_austrncpy` in [ConverterHelpers.cpp](../../../core/libs/prx/libSceIcu/ConverterHelpers.cpp) encode with it. The signatures and conversion behavior follow ICU 78.1's [ustr_cnv.cpp](https://github.com/unicode-org/icu/blob/release-78.1/icu4c/source/common/ustr_cnv.cpp). Closes when: compared with the console.
