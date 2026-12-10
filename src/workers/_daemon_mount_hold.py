"""Secure L6 M7/M8 pre-hold, exec'd inside the *final* mount namespace.

Sent as source to the sandbox's isolated system Python: the product's install
prefix is deliberately not mounted there. No fork, queue mapping or submission.
"""
import ctypes
import os
import signal
import struct
import sys


def retain_mounts() -> None:
    # Linux x86-64 UAPI, linux/io_uring.h. Refuse other ABIs rather than
    # guessing syscall numbers. No SQPOLL thread, registered buffers or SQEs.
    if os.uname().machine != "x86_64" or ctypes.sizeof(ctypes.c_void_p) != 8:
        raise OSError("the cell mount hold requires the Linux x86-64 ABI")
    syscall = ctypes.CDLL(None, use_errno=True).syscall

    def checked(result: int) -> int:
        if result < 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err))
        return result

    params = ctypes.create_string_buffer(120)  # struct io_uring_params
    struct.pack_into("=I", params, 8, 1 << 6)  # flags: IORING_SETUP_R_DISABLED
    ring = checked(syscall(425, 1, ctypes.byref(params)))  # io_uring_setup
    try:
        # An open mountinfo pins this namespace and its root. It is not an
        # nsfs descriptor, a directory, a lock, or a communication endpoint.
        mountinfo = os.open("/proc/self/mountinfo", os.O_RDONLY | os.O_CLOEXEC)
        try:
            checked(syscall(427, ring, 2, ctypes.byref(ctypes.c_int(mountinfo)), 1))  # REGISTER_FILES
        finally:
            os.close(mountinfo)
        # Empty allow-lists for both SQEs and registration. The kernel needs a
        # non-null restriction pointer even with zero entries. Only now enable.
        empty = ctypes.create_string_buffer(16)
        checked(syscall(427, ring, 11, ctypes.byref(empty), 0))  # REGISTER_RESTRICTIONS
        checked(syscall(427, ring, 12, 0, 0))  # REGISTER_ENABLE_RINGS
        os.set_inheritable(ring, True)
    except BaseException:
        os.close(ring)
        raise


if __name__ == "__main__":
    try:
        retain_mounts()
    except OSError as exc:
        print(f"L6 daemon mount hold refused: {exc}", file=sys.stderr)
        sys.exit(125)
    # Undo CPython's ignored dispositions before replacing the existing hold
    # shell. The launcher already restored these signals for its command.
    for number in (signal.SIGPIPE, signal.SIGXFSZ):
        signal.signal(number, signal.SIG_DFL)
    try:
        os.execv(sys.argv[1], sys.argv[1:])
    except OSError as exc:
        print(f"L6 daemon hold exec failed: {exc}", file=sys.stderr)
        sys.exit(126)
