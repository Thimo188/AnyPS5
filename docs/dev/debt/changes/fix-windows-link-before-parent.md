# libc

## add Functional

- [Windows link before `..`](../../../core/libs/prx/libc/src/General.cpp) (libc) - on Windows, a `..` after a symbolic link component follows the link first, as FreeBSD 11.4 `lookup()` does: a directory link passes, a file link gives ENOTDIR, a dangling link gives ENOENT and a link loop gives ELOOP. A file-type link (created without `SYMBOLIC_LINK_FLAG_DIRECTORY`) whose target is a directory is the exception: opening it fails with `ERROR_ACCESS_DENIED`, so `link/..` reports ENOTDIR and `stat` of the link reports EACCES where FreeBSD follows it. Measured on Windows 11 10.0.26300.
