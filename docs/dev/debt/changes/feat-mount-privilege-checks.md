# libkernel

## change [nmount]

- [nmount](../../../core/libs/prx/libkernel/File/src/Stdio.cpp) (libkernel) follows FreeBSD 11.4's [`sys_nmount`, `vfs_buildopts` and `vfs_donmount`](https://github.com/freebsd/freebsd-src/blob/8c639945a44588f6cfdddfb057bb5aad88735da0/sys/kern/vfs_mount.c): an odd or short (under 4) vector count, more than 1024 vectors, names and values (plus 48 bytes per option) totalling over 64 KiB or a name not ending in NUL gives `EINVAL`, unreadable memory gives `EFAULT`, a missing or unterminated `fstype` or `fspath` gives `EINVAL` (the message goes to a given `errmsg` value), and a type over 16 or a path over 88 bytes gives `ENAMETOOLONG`. Any other call fails with `EPERM`, because `vfs_domount` checks `PRIV_VFS_MOUNT` before it looks up the type and [`prison_priv_check`](https://github.com/freebsd/freebsd-src/blob/8c639945a44588f6cfdddfb057bb5aad88735da0/sys/kern/kern_jail.c) refuses it to a jailed caller without `allow.mount`. The jail model is not measured on a console; no file system is mounted. Prospero Themes (PPSA90210) imports nmount but opens its theme library without calling it

# libkernel_sys

## add Functional

- [mount and unmount](../../../core/libs/prx/libkernel_sys/Export.cpp) (libkernel_sys) follow FreeBSD 11.4's [`sys_unmount` and `sys_mount`](https://github.com/freebsd/freebsd-src/blob/8c639945a44588f6cfdddfb057bb5aad88735da0/sys/kern/vfs_mount.c). `unmount` fails with `EPERM` for every argument: the `PRIV_VFS_UNMOUNT` check precedes the path copy-in, and [`prison_priv_check`](https://github.com/freebsd/freebsd-src/blob/8c639945a44588f6cfdddfb057bb5aad88735da0/sys/kern/kern_jail.c) refuses it to a jailed caller without `allow.mount`. `mount` copies the type with the 16-byte `MFSNAMELEN` bound (`EFAULT`, `ENAMETOOLONG`) and gives `ENOENT` for an empty type; any other type throws, as the registered file systems, their `cmount` argument copy-in and the later `EPERM` of `vfs_domount` are not modelled. A title is jailed per `prison_priv_check`; not measured on a console. [nmount](../../../core/libs/prx/libkernel/File/src/Stdio.cpp) is in libkernel
