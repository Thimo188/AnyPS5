# libkernel

## change [fstat on a guest socket]

- [fstat on a guest socket](../../../core/libs/prx/libkernel/Socket/src/Udp.cpp) (libkernel) clears write bits only on this process's shutdown, where FreeBSD's socantsendmore also follows a peer reset. A peer's shutdown or close clears read bits after queued data is drained. On macOS this uses a nonblocking stream peek because POLLRDHUP is unavailable; reset handling there is unverified. st_size is the host's queued-byte count, which for a Linux datagram socket is the size of the next datagram where FreeBSD counts every queued byte. A socketpair end's st_ino comes from a counter this process starts at 1, where FreeBSD's uipc_sense uses one counter for every local socket on the system, so the numbers differ from the console's.
