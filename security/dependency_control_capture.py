"""Bounded POSIX subprocess capture for fixed public advisory controls."""
import os
import selectors
import signal
import subprocess
import time

MAX_STDOUT = 1_000_000
MAX_STDERR = 65_536
MAX_STREAM_STDOUT = 301_000_000  # One bounded ecosystem artifact plus headers.


class CaptureLimitError(ValueError):
    """Fixed diagnostic; never include child output."""


def capture(args, *, cwd, env, timeout, stdin_bytes=None, stdout_limit=MAX_STDOUT, stdout_sink=None):
    """Bound retained stdout/stderr; terminate process group on timeout/overflow.

    Optional trusted stdout sink receives bounded chunks without retaining them here.
    Intended for the Linux CI runner, not a general sandbox or disk/network quota.
    """
    start = time.monotonic()
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    if (stdin_bytes is not None and (not isinstance(stdin_bytes, bytes) or
                                     not 0 < len(stdin_bytes) <= 16_384)):
        raise CaptureLimitError("Subprocess input outside capture limit")
    ceiling = MAX_STDOUT if stdout_sink is None else MAX_STREAM_STDOUT
    if (stdout_sink is not None and not callable(stdout_sink)) or type(stdout_limit) is not int or not 0 < stdout_limit <= ceiling:
        raise CaptureLimitError("Subprocess output limit invalid")
    limits = {"stdout": stdout_limit, "stderr": MAX_STDERR}
    counts = {"stdout": 0, "stderr": 0}
    input_offset = 0
    with subprocess.Popen(args, cwd=cwd, env=env, stdin=subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          start_new_session=True) as proc:
        try:
            with selectors.DefaultSelector() as selector:
                for name in buffers:
                    selector.register(getattr(proc, name), selectors.EVENT_READ, name)
                if stdin_bytes is not None:
                    os.set_blocking(proc.stdin.fileno(), False)
                    selector.register(proc.stdin, selectors.EVENT_WRITE, "stdin")
                while selector.get_map():
                    remaining = timeout - (time.monotonic() - start)
                    if remaining <= 0:
                        raise subprocess.TimeoutExpired(args, timeout)
                    events = selector.select(remaining)
                    if not events:
                        raise subprocess.TimeoutExpired(args, timeout)
                    for key, _ in events:
                        name = key.data
                        if name == "stdin":
                            try:
                                input_offset += os.write(key.fd, stdin_bytes[input_offset:input_offset + 4096])
                            except BlockingIOError:
                                continue
                            except BrokenPipeError:
                                raise CaptureLimitError("Subprocess did not receive complete input") from None
                            if input_offset == len(stdin_bytes):
                                selector.unregister(key.fileobj)
                                proc.stdin.close()
                            continue
                        chunk = os.read(key.fd, min(16384, limits[name] - counts[name] + 1))
                        if not chunk:
                            selector.unregister(key.fileobj)
                        elif counts[name] + len(chunk) > limits[name]:
                            raise CaptureLimitError("Scanner output exceeded capture limit")
                        else:
                            counts[name] += len(chunk)
                            if name == "stdout" and stdout_sink is not None:
                                stdout_sink(chunk)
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
               "stdoutBytes": counts["stdout"], "stderrBytes": counts["stderr"]}
    return bytes(buffers["stdout"]), bytes(buffers["stderr"]), code, metrics
