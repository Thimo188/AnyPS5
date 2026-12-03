# libkernel

## add Functional

- [sem_init, sem_destroy, sem_getvalue, sem_wait, sem_trywait, sem_timedwait, sem_reltimedwait_np, sem_post](../../../core/libs/prx/libkernel/Pthread/Posix/Sem.cpp) (libkernel) - console fault handling is unmeasured: semaphore storage and output pointers are validated via `GuestCopyIn_nid_no_patch` and `GuestCopyOut_nid_no_patch`, returning `EINVAL` on invalid semaphore descriptors and `EFAULT` on unwritable or unmapped destination memory as host-safety fallbacks.
