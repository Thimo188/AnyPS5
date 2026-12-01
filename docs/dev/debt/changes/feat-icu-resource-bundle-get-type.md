# libSceIcu

## add Functional

- [ResourceBundle::getType](../../../core/libs/prx/libSceIcu/ResourceBundle.cpp) reads the guest `ResourceBundle::fResource` pointer at byte 8 and `UResourceBundle::fRes` at byte 172. It maps all encoded resource types using the public enum from [ICU 68.2](https://github.com/unicode-org/icu/blob/84e1f26ea77152936e70d53178a816dbfbf69989/icu4c/source/common/uresdata.cpp). A null resource pointer returns `URES_NONE` and invalid objects or unreadable fields throw. Closes when: the ABI and behavior are verified with a console-created bundle.
