"""Launch gateways and run integration tests in isolated working directories."""

import errno
import os
import random
import shlex
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path


PATH_OPTIONS = {"--config", "--assets-dir", "--secret-file", "--static-bundle",
                "--mascot-file",
                "--tls-cert", "--tls-key", "--dashboard-token-file", "--stats-file",
                "--session-state-file",
                "--log-unknown-languages", "--dots-ca-file", "--dots-cert-file",
                "--dots-key-file"}


def windows_path(value):
    absolute = str(Path(value).absolute())
    return "Z:" + absolute.replace("/", "\\")


def ephemeral_port_range():
    """Return the range the system assigns automatic (port 0) binds from."""
    try:
        low, high = map(int, Path("/proc/sys/net/ipv4/ip_local_port_range").read_text().split())
        return low, high
    except (OSError, ValueError):
        return 49152, 65535  # IANA dynamic range, the Windows and macOS default


def _can_bind(family, address, dual_stack=False):
    try:
        probe = socket.socket(family, socket.SOCK_STREAM)
    except OSError:
        return None  # the family is unavailable
    with probe:
        try:
            if dual_stack:
                probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            probe.bind(address)
        except OSError as error:
            if error.errno in (errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT):
                return None  # no such address here, for example IPv6 disabled
            return False
    return True


def port_is_free(port):
    """Check every address the gateway or a test binds the port on.

    The gateways listen on 127.0.0.1, ::1 or the dual-stack wildcard. Linux
    refuses a wildcard bind while any address holds the port, but Windows
    allows a wildcard bind beside a socket on 127.0.0.1, so each loopback
    address is checked on its own as well.
    """
    checks = [_can_bind(socket.AF_INET, ("127.0.0.1", port)),
              _can_bind(socket.AF_INET6, ("::1", port))]
    wildcard = _can_bind(socket.AF_INET6, ("::", port), dual_stack=True)
    checks.append(_can_bind(socket.AF_INET, ("0.0.0.0", port)) if wildcard is None else wildcard)
    return False not in checks


_ISSUED_PORTS = set()


def unused_port():
    """Return a free port that no automatic bind can be given.

    A port taken from bind(("127.0.0.1", 0)) and closed goes back to the
    ephemeral range. A gateway that is stopped and started again on it can
    then find it taken by any automatic bind made in between, such as a test
    HTTP server or the gateway's own internal listener, and the readiness
    probe connects to that socket instead. Ports outside the range are never
    handed out automatically. A port is returned at most once per process,
    so several ports chosen before any is bound are distinct.
    """
    low, high = ephemeral_port_range()
    candidates = [port for port in range(20000, 65536)
                  if not low <= port <= high and port not in _ISSUED_PORTS]
    for port in random.sample(candidates, min(len(candidates), 200)):
        if port_is_free(port):
            _ISSUED_PORTS.add(port)
            return port
    raise RuntimeError(f"no free port outside the ephemeral range {low}-{high}")


LISTENING = b"Ankah listening on "


def listening_announcements(log_path):
    """Count the gateway's listening lines in its log file.

    Read through a separate file object so the offset the gateway writes at
    is left alone.
    """
    try:
        return Path(log_path).read_bytes().count(LISTENING)
    except FileNotFoundError:
        return 0


def wait_for_gateway(process, log_path, port, announced, timeout=15):
    """Wait until this gateway owns its listener; return None, or why not.

    A successful connection to the port does not show which process accepted
    it. The gateway writes its listening line only after its own listener is
    bound, so readiness requires a new line beyond `announced`, the count
    taken before the process started, and then a connection.
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            return Path(log_path).read_bytes().decode(errors="replace") or "gateway exited"
        if listening_announcements(log_path) > announced:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=.1):
                    return None
            except OSError:
                pass
        time.sleep(.02)
    return "gateway startup timeout"


def gateway_command(executable, arguments):
    runner = shlex.split(os.environ.get("ANKAH_TEST_RUNNER", ""))
    windows_paths = os.environ.get("ANKAH_TEST_WINDOWS_PATHS") == "1"
    converted = []
    path_next = False
    for argument in arguments:
        if path_next and windows_paths and argument:
            converted.append(windows_path(argument))
        else:
            converted.append(str(argument))
        path_next = argument in PATH_OPTIONS
    return [*runner, executable, *converted]


def start_gateway(executable, arguments, **options):
    """Use console control, not forced termination, for Windows drain tests."""
    windows = os.name == "nt" or os.environ.get("ANKAH_TEST_WINDOWS_PATHS") == "1"
    command = gateway_command(executable, arguments)
    if not windows:
        return subprocess.Popen(command, **options)
    runner = shlex.split(os.environ.get("ANKAH_TEST_RUNNER", ""))
    helper = str(Path(executable).with_name("ankah-windows-process.exe"))
    child = command[len(runner):]
    if os.name != "nt":
        child[0] = windows_path(child[0])

    class ConsoleProcess(subprocess.Popen):
        def terminate(self):
            if self.poll() is None:
                self.stdin.write(b"q")
                self.stdin.flush()

        def kill(self):
            if self.poll() is None:
                self.stdin.write(b"k")
                self.stdin.flush()

    return ConsoleProcess([*runner, helper, *child], stdin=subprocess.PIPE, **options)


if __name__ == "__main__":
    # CTest supplies absolute paths. Each invocation, including repeated runs,
    # gets fresh default session/statistics paths while preserving the test's
    # environment, output, and exit status. Individual fixtures should still
    # give independent gateways their own persistence paths.
    with tempfile.TemporaryDirectory(prefix="ankah-test-") as work:
        result = subprocess.run([sys.executable, *sys.argv[1:]], cwd=work)
    sys.exit(result.returncode)
