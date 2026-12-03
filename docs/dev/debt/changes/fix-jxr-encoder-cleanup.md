# libSceJxr

## add Functional

- [PKImageEncode guest-pointer failures](../../../core/libs/prx/libSceJxr/src/ImageEncode.cpp) are not measured on a console. An unwritable release output throws before the stream is closed. Once the output is cleared, Release owns and frees the encoder even if the close callback throws; it does not write encoder fields after closing. Create keeps an unpublished allocation under a scoped owner when a checked copy fails or throws. These failure/cleanup choices differ from the unchecked pointer accesses in pinned jxrlib; callback exceptions and concurrent guest memory changes have no console comparison. Closes when: compared with the console.
