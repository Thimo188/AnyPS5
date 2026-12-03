# libSceLibreSsl3

## add Functional

- [d2i_X509_CRL guest-pointer failures](../../../core/libs/prx/libSceLibreSsl3/src/X509Crl.cpp) have no console comparison. An unreadable input slot follows the bad-header error path; inaccessible output or cursor writes throw. A reusable output is cleared through a checked write before releasing its previous reference, including malformed DER, as in the existing replacement behavior. Unpublished decoded objects are freed on failed or throwing copies; an object already published through output remains caller-owned if the input cursor cannot be advanced. Concurrent changes to guest slots are not transactional. Closes when: compared with the console.
