# libSceIcu

## add Functional

- [ures_getLocaleByType](../../../core/libs/prx/libSceIcu/ResourceBundle.cpp) has unverified console ABI and entry offsets. The getter reads the ICU 68.2 guest data-entry names, using the selected resource for the actual locale and the top-level bundle for the valid locale. Closes when: the signature, offsets, and fallback results are compared with the console.
