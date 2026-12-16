"""Bounded POSIX subprocess capture for fixed public advisory controls."""
import os
import selectors
import signal
import subprocess
import time

MAX_STDOUT = 1_000_000
MAX_STDERR = 65_536


class CaptureLimitError(ValueError):
    """Fixed diagnostic; never include child output."""


def capture(args, *, cwd, env, timeout):
    """Bound retained stdout/stderr; terminate process group on timeout/overflow.

    Intended for the Linux CI runner, not a general sandbox or disk/network quota.
    """
    start = time.monotonic()
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    limits = {"stdout": MAX_STDOUT, "stderr": MAX_STDERR}
    with subprocess.Popen(args, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          start_new_session=True) as proc:
        try:
            with selectors.DefaultSelector() as selector:
                for name in buffers:
                    selector.register(getattr(proc, name), selectors.EVENT_READ, name)
                while selector.get_map():
                    remaining = timeout - (time.monotonic() - start)
                    if remaining <= 0:
                        raise subprocess.TimeoutExpired(args, timeout)
                    events = selector.select(remaining)
                    if not events:
                        raise subprocess.TimeoutExpired(args, timeout)
                    for key, _ in events:
                        name = key.data
                        chunk = os.read(key.fd, min(16384, limits[name] - len(buffers[name]) + 1))
                        if not chunk:
                            selector.unregister(key.fileobj)
                        elif len(buffers[name]) + len(chunk) > limits[name]:
                            raise CaptureLimitError("Scanner output exceeded capture limit")
                        else:
                            buffers[name].extend(chunk)
                code = proc.wait(timeout=max(0, timeout - (time.monotonic() - start)))
        except BaseException:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()
            raise
    metrics = {"elapsedMs": round((time.monotonic() - start) * 1000),
               "stdoutBytes": len(buffers["stdout"]), "stderrBytes": len(buffers["stderr"])}
    return bytes(buffers["stdout"]), bytes(buffers["stderr"]), code, metrics
