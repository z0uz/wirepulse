"""Shared concurrency limiter for external ``tshark`` subprocesses.

A captured packet or a burst of API requests can otherwise spawn an unbounded
number of tshark processes. All live decode/tree/filter/validate paths acquire
this semaphore around their subprocess invocation.
"""
import subprocess
import threading

TSHARK_CONCURRENCY = 4
TSHARK_SEM = threading.BoundedSemaphore(TSHARK_CONCURRENCY)


def run_tshark(cmd, **kwargs):
    """Run a tshark command while holding the global tshark concurrency slot."""
    with TSHARK_SEM:
        return subprocess.run(cmd, **kwargs)
