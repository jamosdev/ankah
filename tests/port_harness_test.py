"""Controlled port collisions for the shared gateway test harness."""
import http.server
import random
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import process_support
from process_support import (ephemeral_port_range, listening_announcements, start_gateway,
                             unused_port, wait_for_gateway)

EXE, ASSETS = sys.argv[1:3]
del sys.argv[1:3]


class PlainServer(http.server.HTTPServer):
    # No SO_REUSEADDR, so no platform lets the gateway share the port with it.
    allow_reuse_address = False


class Plain(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Length', '0')
        self.end_headers()


class Allocator(unittest.TestCase):
    def test_ports_are_outside_the_ephemeral_range_and_distinct(self):
        low, high = ephemeral_port_range()
        ports = [unused_port() for _ in range(100)]
        self.assertEqual(len(set(ports)), len(ports))
        for port in ports:
            self.assertFalse(low <= port <= high, (port, low, high))

    def test_a_port_in_use_is_skipped(self):
        low, high = ephemeral_port_range()
        candidates = [port for port in range(20000, 65536) if not low <= port <= high
                      and port not in process_support._ISSUED_PORTS]
        busy = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(busy.close)
        for port in random.sample(candidates, 50):
            try:
                busy.bind(('127.0.0.1', port))
                break
            except OSError:
                continue
        else:
            self.skipTest('no bindable port outside the ephemeral range')
        busy.listen()
        taken = busy.getsockname()[1]
        spare = next(port for port in candidates
                     if port != taken and process_support.port_is_free(port))
        # The busy port is offered first; the allocator must pass over it.
        with mock.patch.object(process_support.random, 'sample', return_value=[taken, spare]):
            self.assertEqual(unused_port(), spare)


class Readiness(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / 'secret').write_text('5a' * 32)
        self.log_path = self.root / 'gateway.log'
        self.log = self.log_path.open('wb')
        self.addCleanup(self.log.close)
        self.process = None
        self.addCleanup(self.stop)

    def start(self, port):
        announced = listening_announcements(self.log_path)
        self.process = start_gateway(EXE, [
            '--listen', f'127.0.0.1:{port}', '--upstream', '127.0.0.1:9',
            '--public-origin', f'http://localhost:{port}',
            '--secret-file', str(self.root / 'secret'), '--assets-dir', ASSETS,
            '--no-session-state-file', '--no-stats-file',
        ], cwd=self.root, stdout=self.log, stderr=self.log)
        return wait_for_gateway(self.process, self.log_path, port, announced)

    def stop(self):
        if self.process and self.process.poll() is None:
            self.process.terminate()
            self.process.wait(15)

    def test_a_foreign_listener_on_the_port_is_not_mistaken_for_the_gateway(self):
        port = unused_port()
        foreign = PlainServer(('127.0.0.1', port), Plain)
        threading.Thread(target=foreign.serve_forever, daemon=True).start()
        self.addCleanup(foreign.server_close)
        self.addCleanup(foreign.shutdown)
        # The collision is real: a connection-only probe would have passed.
        with socket.create_connection(('127.0.0.1', port), timeout=2):
            pass
        failure = self.start(port)
        self.assertIsNotNone(failure, 'readiness accepted a listener the gateway does not own')
        self.assertIn('failed to listen', failure)

    def test_the_gateway_is_ready_again_on_its_port_after_a_restart(self):
        port = unused_port()
        self.assertIsNone(self.start(port))
        self.stop()
        self.assertIsNone(self.start(port))
        self.assertEqual(listening_announcements(self.log_path), 2)


if __name__ == '__main__':
    unittest.main(verbosity=2)
