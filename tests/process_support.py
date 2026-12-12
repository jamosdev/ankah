"""Launch gateways and run integration tests in isolated working directories."""

import os
import random
import shlex
import socket
import subprocess
import sys
import tempfile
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


def port_is_free(port):
    """Check the port the way the gateway binds it: dual-stack wildcard."""
    try:
        probe, address = socket.socket(socket.AF_INET6, socket.SOCK_STREAM), ("::", port)
    except OSError:
        probe, address = socket.socket(socket.AF_INET, socket.SOCK_STREAM), ("0.0.0.0", port)
    with probe:
        try:
            if probe.family == socket.AF_INET6:
                probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            probe.bind(address)
        except OSError:
            return False
    return True


def unused_port():
    """Return a free port that no automatic bind can be given.

    A port taken from bind(("127.0.0.1", 0)) and closed goes back to the
    ephemeral range. A gateway that is stopped and started again on it can
    then find it taken by any automatic bind made in between, such as a test
    HTTP server or the gateway's own internal listener, and the readiness
    probe connects to that socket instead. Ports outside the range are never
    handed out automatically.
    """
    low, high = ephemeral_port_range()
    candidates = [port for port in range(20000, 65536) if not low <= port <= high]
    for port in random.sample(candidates, min(len(candidates), 200)):
        if port_is_free(port):
            return port
    raise RuntimeError(f"no free port outside the ephemeral range {low}-{high}")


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
