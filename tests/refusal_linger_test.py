"""Check that the wait after an early refusal ends, whatever the client does.

A request refused before its body has arrived is answered at once. The gateway
then ends its side of the stream and discards late input for five seconds, so
that the late body does not reset the connection and destroy the response.
upload_test.py checks that the response survives. This test checks the
deadline: input that keeps arriving must not extend it, and a client that
sends nothing must not hold the connection open either.
"""

import socket
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from process_support import (listening_announcements, start_gateway, unused_port,
                             wait_for_gateway)

EXE, ASSETS = sys.argv[1:3]
del sys.argv[1:3]

# Input sent after the gateway has closed the socket is answered with a reset.
# Platforms report that reset to the sender in different ways.
CLOSED = (BrokenPipeError, ConnectionResetError, ConnectionAbortedError)


def refused_peer(port, method, declared, first_byte_at, give_up_at):
    """Send a request without its body, read the refusal, then send late bytes.

    From `first_byte_at` one byte is sent every 100 ms until the socket reports
    that the gateway has closed it, or until `give_up_at`. The write side is
    never closed. Times are seconds since the request. Returns the reply, the
    time its stream ended, and the time of the error or None.
    """
    head = (f"{method} /api/item HTTP/1.1\r\nHost: localhost:{port}\r\n"
            f"Content-Length: {declared}\r\n\r\n").encode()
    with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        start = time.monotonic()
        sock.sendall(head)
        chunks = []
        while chunk := sock.recv(65536):
            chunks.append(chunk)
        ended = time.monotonic() - start
        time.sleep(max(0, first_byte_at - ended))
        while time.monotonic() - start < give_up_at:
            try:
                sock.send(b"x")
            except CLOSED:
                return b"".join(chunks), ended, time.monotonic() - start
            time.sleep(.1)
    return b"".join(chunks), ended, None


class RefusalLinger(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        (root / "secret").write_text("5a" * 32)
        log_path = root / "gateway.log"
        log = log_path.open("wb")
        self.addCleanup(log.close)
        self.port = unused_port()
        announced = listening_announcements(log_path)
        self.process = start_gateway(EXE, [
            "--listen", f"127.0.0.1:{self.port}", "--upstream", "127.0.0.1:9",
            "--public-origin", f"http://localhost:{self.port}",
            "--secret-file", str(root / "secret"), "--assets-dir", ASSETS,
            "--no-session-state-file", "--no-stats-file",
        ], cwd=root, stdout=log, stderr=log)
        self.addCleanup(self.stop)
        self.assertIsNone(wait_for_gateway(self.process, log_path, self.port, announced))

    def stop(self):
        if self.process.poll() is None:
            self.process.terminate()
            self.process.wait(15)

    def check_refusal(self, status, reply, ended):
        head, _, body = reply.partition(b"\r\n\r\n")
        self.assertTrue(head.startswith(b"HTTP/1.1 %d " % status), reply[:200])
        self.assertEqual(reply.count(b"HTTP/1.1 "), 1, reply[:400])
        lengths = [int(line.split(b":")[1]) for line in head.split(b"\r\n")
                   if line.lower().startswith(b"content-length:")]
        self.assertEqual(lengths, [len(body)], reply[:400])
        self.assertLess(ended, 2, "the refusal was not sent at once")

    def test_the_wait_ends_with_and_without_late_input(self):
        with ThreadPoolExecutor(2) as pool:
            trickling = pool.submit(refused_peer, self.port, "PUT", 4096, 0, 8)
            idle = pool.submit(refused_peer, self.port, "POST", 3145728, 8, 9)

        with self.subTest("input keeps arriving"):
            reply, ended, closed = trickling.result()
            self.check_refusal(405, reply, ended)
            self.assertIsNotNone(closed, "late input kept the connection open for 8 s")
            self.assertGreater(closed, 4, "the gateway did not wait for late input")

        with self.subTest("no input until the wait is over"):
            reply, ended, closed = idle.result()
            self.check_refusal(413, reply, ended)
            self.assertIsNotNone(closed, "the connection was still open 8 s after the refusal")


if __name__ == "__main__":
    unittest.main(verbosity=2)
