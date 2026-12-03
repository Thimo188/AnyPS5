# libSceNpCppWebApi

## add Functional

- [Checked IntrusivePtr and leaderboard guest access](../../../core/libs/prx/libSceNpCppWebApi/Export.cpp) has no console comparison for inaccessible guest memory. Changed IntrusivePtr accessors, default constructors and ResponseHeaderBase construction/readout throw instead of returning a fabricated empty value or accepting failed initialization. RecordScore scalar setters use the existing checked scalar writer: a rejected value or unwritable value/presence span throws before writing the flag; concurrent memory changes are not transactional. Valid-pointer bookkeeping and main's vector-handle ownership tracking are retained. Closes when: compared with the console.
