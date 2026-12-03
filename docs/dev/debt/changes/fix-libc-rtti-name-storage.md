# libc

## change [RTTI type-name data]

- [RTTI type-name data](../../../core/libs/prx/libc/src/RttiNames.cpp) has unverified pointer identity and interaction with the host C++ runtime. It exposes 152 distinct, read-only, NUL-terminated type-name strings by guest NID. Names match a public NID catalogue and bytes and sizes match two version-labelled images whose labels are not authenticated. The six exception-runtime class names have local storage too.
