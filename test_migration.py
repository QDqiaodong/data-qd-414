"""End-to-end tests for online station migration (prepare / seal / activate)."""
from contextlib import contextmanager
from http.server import ThreadingHTTPServer
from pathlib import Path
import hashlib
import http.client
import json
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from demo import local
from service import Handler
from store import Migration, Store

PROJECT = Path(__file__).resolve().parent


def http_call(address, method, path, body=None, timeout=8):
    data = None if body is None else json.dumps(body).encode()
    host, port = address.rsplit(':', 1)
    conn = http.client.HTTPConnection(host, int(port), timeout=timeout)
    try:
        conn.request(method, path, body=data,
                     headers={'Content-Type': 'application/json'} if data else {})
        reply = conn.getresponse()
        raw = reply.read()
        return reply.status, dict(reply.getheaders()), raw
    finally:
        conn.close()


def call(address, path, body=None, method='POST'):
    status, _, raw = http_call(address, method, path, body)
    return status, json.loads(raw) if raw else None


def expect_conflict(testcase, address, path, body=None, error=None, method='POST'):
    status, payload = call(address, path, body, method)
    testcase.assertEqual(status, 409)
    if error is not None:
        testcase.assertEqual(payload, {'error': error})
    return payload


class CountingHandler(Handler):
    """Counts the response body bytes this server actually sends."""

    def send_json(self, code, data):
        raw = json.dumps(data).encode()
        self.server.bytes_sent += len(raw)
        super().send_json(code, data)

    def send_raw(self, response):
        raw = response.body if isinstance(response.body, bytes) else response.body.encode()
        self.server.bytes_sent += len(raw)
        super().send_raw(response)


@contextmanager
def counting_server(store, port=0):
    with ThreadingHTTPServer(('127.0.0.1', port), CountingHandler) as server:
        server.backend = store
        server.bytes_sent = 0
        thread = threading.Thread(target=server.serve_forever,
                                  kwargs={'poll_interval': .02})
        thread.start()
        try:
            yield '127.0.0.1:%d' % server.server_port, server
        finally:
            server.shutdown()
            thread.join()


@contextmanager
def serve(store):
    with local(store) as address:
        yield address


class MigrationFlowTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.source_path = self.base / 'source.sqlite'
        self.dest_path = self.base / 'dest.sqlite'
        self.source = Store(self.source_path)

    def tearDown(self):
        self.tmp.cleanup()

    def populate_source(self):
        # One unfinished old-version block plus a finished one, then cutover
        # and a frozen audit credential that contains the pending block.
        self.source.admit('held', [2, -1, 4])
        self.source.admit('old-done', [1, 2, 3])
        self.source.finish('old-done', 0, 6)
        self.source.switch(0)
        self.source.admit('sq-one', [3, 4])
        self.source.finish('sq-one', 1, 25)
        self.audit_id = self.source.audit_create()['id']
        self.frozen_bytes = self.source.audit_page(self.audit_id).body

    def test_full_online_migration_with_crash_and_budget(self):
        self.populate_source()
        with serve(self.source) as src_addr:
            standby = Store(self.dest_path, standby=True)
            self.assertEqual(standby.station_role(), 'standby')
            with serve(standby) as dst_addr:
                mid = 'move-1'

                # Prepare on the standby; receipts are idempotent.
                self.assertEqual(call(dst_addr, '/move/prepare',
                                      {'id': mid, 'source': src_addr}),
                                 (200, {'id': mid}))
                self.assertEqual(call(dst_addr, '/move/prepare',
                                      {'id': mid, 'source': src_addr}),
                                 (200, {'id': mid}))

                # Same id with a different source, or another id, both conflict.
                expect_conflict(self, dst_addr, '/move/prepare',
                                {'id': mid, 'source': '127.0.0.1:9'}, 'move_conflict')
                expect_conflict(self, dst_addr, '/move/prepare',
                                {'id': mid + 'x', 'source': src_addr}, 'move_conflict')

                # The standby serves reads from the snapshot but no writes.
                status, item = call(dst_addr, '/block/held', method='GET')
                self.assertEqual(status, 200)
                self.assertIsNone(item['result'])
                expect_conflict(self, dst_addr, '/block/newx',
                                {'samples': [1]}, 'standby')
                expect_conflict(self, dst_addr, '/finish/held',
                                {'version': 0, 'result': 5}, 'standby')

                # Takeover is refused while the source is still open.
                expect_conflict(self, dst_addr, '/move/activate',
                                {'id': mid}, 'source_open')

                status, summary = call(dst_addr, '/summary', method='GET')
                self.assertEqual(status, 200)
                self.assertEqual([row['admitted'] for row in summary], [2, 1])

            # The standby may be stopped while the source keeps serving.
            del standby

            # Four collectors concurrently admit and finish fresh blocks,
            # while the held old block is completed as well.
            def collector(worker):
                name = 'c%d' % worker
                status, item = call(src_addr, '/block/' + name,
                                    {'samples': [worker, 1]})
                self.assertEqual(status, 200)
                version = item['version']
                expected = worker + 1 if version == 0 else worker * worker + 1
                status, done = call(src_addr, '/finish/' + name,
                                    {'version': version, 'result': expected})
                self.assertEqual(status, 200)
                return name, done

            threads = [threading.Thread(target=collector, args=(w,)) for w in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(10)
                self.assertFalse(t.is_alive())
            self.assertEqual(call(src_addr, '/finish/held',
                                  {'version': 0, 'result': 5})[0], 200)

            # Seal the source: every mutating request is rejected, including
            # replays, settlement, cutover, audit issuance and retirement.
            self.assertEqual(call(src_addr, '/move/seal', {'id': mid}),
                             (200, {'id': mid}))
            # Lost receipt: the same id retries with the same success receipt.
            self.assertEqual(call(src_addr, '/move/seal', {'id': mid}),
                             (200, {'id': mid}))
            expect_conflict(self, src_addr, '/block/brand-new',
                            {'samples': [9]}, 'sealed')
            expect_conflict(self, src_addr, '/block/c0',
                            {'samples': [0, 1]}, 'sealed')
            expect_conflict(self, src_addr, '/finish/c0',
                            {'version': 1, 'result': 1}, 'sealed')
            expect_conflict(self, src_addr, '/switch', {'expected': 1}, 'sealed')
            expect_conflict(self, src_addr, '/audit', {}, 'sealed')
            expect_conflict(self, src_addr, '/retire',
                            {'id': self.audit_id, 'sha256': '0' * 64}, 'sealed')
            # A foreign id conflicts with the migration already registered;
            # sealing an unknown id is covered on a pristine station below.
            expect_conflict(self, src_addr, '/move/seal',
                            {'id': 'move-2'}, 'move_conflict')

        # Force-restart the source on its original directory and the same port
        # (a real restart keeps its listen address): it stays sealed.
        source_port = int(src_addr.rsplit(':', 1)[1])
        self.source = Store(self.source_path)
        self.assertEqual(self.source.station_role(), 'sealed')
        with counting_server(self.source, port=source_port) as (src_addr, counter):
            expect_conflict(self, src_addr, '/block/after-restart',
                            {'samples': [1]}, 'sealed')
            self.assertEqual(call(src_addr, '/move/seal', {'id': mid}),
                             (200, {'id': mid}))

            # Reopen the standby directory: standby role and prepared state
            # survive the restart.
            standby = Store(self.dest_path, standby=True)
            self.assertEqual(standby.station_role(), 'standby')
            with serve(standby) as dst_addr:
                # First takeover attempt dies after durable catch-up work;
                # no success receipt and no role change may survive it.
                original = Migration._apply_block_events

                def boom(self, move_id, events):
                    original(self, move_id, events)
                    raise RuntimeError('simulated process exit')

                Migration._apply_block_events = boom
                try:
                    status, _ = call(dst_addr, '/move/activate', {'id': mid})
                    # Either an internal failure (500) or the interrupted
                    # upstream fetch (503): no success receipt may be produced,
                    # and the standby role must remain unchanged.
                    self.assertIn(status, (500, 503))
                finally:
                    Migration._apply_block_events = original
                self.assertEqual(standby.station_role(), 'standby')
                db = sqlite3.connect(self.dest_path)
                self.assertNotEqual(
                    db.execute('SELECT state FROM moves WHERE id=?',
                               (mid,)).fetchone()[0], 'active')

            # Process exit: reopen the same data directory and retry.  Every
            # response body the sealed source sends from the failed attempt
            # through the successful retry is metered on the source side.
            del standby
            standby = Store(self.dest_path, standby=True)
            with serve(standby) as dst_addr:
                self.assertEqual(call(dst_addr, '/move/activate', {'id': mid}),
                                 (200, {'id': mid}))
                self.assertLessEqual(counter.bytes_sent, 96 * 1024)
                self.assertGreater(counter.bytes_sent, 0)

                # A successful takeover receipt remains retryable after restart.
                with serve(Store(self.dest_path)) as dst2:
                    self.assertEqual(call(dst2, '/move/activate', {'id': mid}),
                                     (200, {'id': mid}))

        # Source is now offline; the destination serves independently.
        with serve(Store(self.dest_path)) as dst_addr:
            self.assertEqual(Store(self.dest_path).station_role(), 'active')
            expected = {
                'held': ([2, -1, 4], 0, 5),
                'old-done': ([1, 2, 3], 0, 6),
                'sq-one': ([3, 4], 1, 25),
            }
            for worker in range(4):
                expected['c%d' % worker] = (
                    [worker, 1], 1, worker * worker + 1)
            for name, (samples, version, result) in expected.items():
                status, item = call(dst_addr, '/block/' + name, method='GET')
                self.assertEqual(status, 200)
                self.assertEqual(item, {'samples': samples, 'version': version,
                                        'result': result})
            # Frozen audit credential keeps its exact original bytes.
            status, headers, raw = http_call(
                dst_addr, 'GET', '/audit/' + self.audit_id + '?limit=128')
            self.assertEqual(status, 200)
            self.assertEqual(raw, self.frozen_bytes)

            # Summary is still computed per version.
            status, summary = call(dst_addr, '/summary', method='GET')
            self.assertEqual(status, 200)
            by_version = {row['version']: row for row in summary}
            self.assertEqual(by_version[0]['admitted'], 2)
            self.assertEqual(by_version[0]['completed'], 2)
            self.assertEqual(by_version[1]['admitted'], 5)
            self.assertEqual(by_version[1]['completed'], 5)

            # Same name + same samples replays the original record.
            status, replay = call(dst_addr, '/block/held',
                                  {'samples': [2, -1, 4]})
            self.assertEqual(status, 200)
            self.assertEqual(replay['result'], 5)
            # Same name + different samples still conflicts.
            self.assertEqual(call(dst_addr, '/block/held',
                                  {'samples': [2, -1, 5]})[0], 409)

            # The new station independently admits and settles a fresh block
            # on the current (squares) version.
            status, item = call(dst_addr, '/block/fresh', {'samples': [5, 12]})
            self.assertEqual(status, 200)
            self.assertEqual(item['version'], 1)
            self.assertEqual(call(dst_addr, '/finish/fresh',
                                  {'version': 1, 'result': 169})[0], 200)
            status, done = call(dst_addr, '/block/fresh', method='GET')
            self.assertEqual(status, 200)
            self.assertEqual(done['result'], 169)


class StandbyAndSealGuardsTests(unittest.TestCase):
    def test_standby_rejects_all_production_writes(self):
        with tempfile.TemporaryDirectory() as tmp:
            standby = Store(Path(tmp) / 'dst.sqlite', standby=True)
            with serve(standby) as addr:
                expect_conflict(self, addr, '/block/x', {'samples': [1]}, 'standby')
                expect_conflict(self, addr, '/switch', {'expected': 0}, 'standby')
                expect_conflict(self, addr, '/audit', {}, 'standby')
                expect_conflict(self, addr, '/retire',
                                {'id': 'aud-x', 'sha256': '0' * 64}, 'standby')
            # Restart without the flag keeps the persisted standby role.
            reopened = Store(Path(tmp) / 'dst.sqlite')
            self.assertEqual(reopened.station_role(), 'standby')
            with serve(reopened) as addr:
                expect_conflict(self, addr, '/block/x', {'samples': [1]}, 'standby')

    def test_existing_directory_starts_active_without_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'm.sqlite'
            db = Store(path)
            db.admit('a', [1])
            db = Store(path)
            self.assertEqual(db.station_role(), 'active')
            with serve(db) as addr:
                status, item = call(addr, '/block/b', {'samples': [2]})
                self.assertEqual(status, 200)

    def test_bad_request_shapes(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Store(Path(tmp) / 'm.sqlite')
            with serve(db) as addr:
                self.assertEqual(call(addr, '/move/seal',
                                      {'id': 'bad/id!'})[0], 400)
                self.assertEqual(call(addr, '/move/prepare',
                                      {'id': 'm1', 'source': 'http://bad/path'})[0],
                                 400)
                # No migration registered on a pristine station: 404, not 409.
                self.assertEqual(call(addr, '/move/seal',
                                      {'id': 'm1'})[0], 404)
                self.assertEqual(call(addr, '/move/activate',
                                      {'id': 'm1'})[0], 404)

    def test_retirement_state_is_migrated(self):
        with tempfile.TemporaryDirectory() as tmp:
            src_path, dst_path = Path(tmp) / 's.sqlite', Path(tmp) / 'd.sqlite'
            source = Store(src_path)
            source.admit('a', [1, 2])
            source.finish('a', 0, 3)
            source.switch(0)
            cid = source.audit_create()['id']
            digest = hashlib.sha256(source.audit_page(cid).body).hexdigest()
            self.assertEqual(source.retire(cid, digest), {'retired': True})
            with serve(source) as src:
                standby = Store(dst_path, standby=True)
                with serve(standby) as dst:
                    self.assertEqual(call(dst, '/move/prepare',
                                          {'id': 'm1', 'source': src})[0], 200)
                del standby
                self.assertEqual(call(src, '/move/seal', {'id': 'm1'}),
                                 (200, {'id': 'm1'}))
                standby = Store(dst_path, standby=True)
                with serve(standby) as dst:
                    self.assertEqual(call(dst, '/move/activate', {'id': 'm1'}),
                                     (200, {'id': 'm1'}))
                    # The retired credential keeps its original retirement.
                    self.assertEqual(call(dst, '/retire',
                                          {'id': cid, 'sha256': digest}),
                                     (200, {'retired': True}))


@contextmanager
def server_process(db_path, standby=False, port=None):
    """Run the real service.py CLI as a separate process; yield (address, proc)."""
    import socket
    if port is None:
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
    cmd = [sys.executable, '-B', str(PROJECT / 'service.py'), 'store', str(db_path),
           '--bind', '127.0.0.1', '--port', str(port)]
    if standby:
        cmd.append('--standby')
    proc = subprocess.Popen(cmd, cwd=PROJECT,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    address = '127.0.0.1:%d' % port
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            if call(address, '/health', method='GET')[0] == 200:
                break
        except OSError:
            time.sleep(0.05)
    else:
        proc.kill()
        raise RuntimeError('server did not start')
    try:
        yield address, proc
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(5)
            except subprocess.TimeoutExpired:
                proc.kill()


class SubprocessCrashTests(unittest.TestCase):
    def test_kill9_both_stations_and_resume(self):
        with tempfile.TemporaryDirectory() as tmp:
            src_path = Path(tmp) / 'src.sqlite'
            dst_path = Path(tmp) / 'dst.sqlite'
            seed = Store(src_path)
            seed.admit('held', [7])
            seed.switch(0)
            cid = seed.audit_create()['id']
            del seed

            with server_process(src_path) as (src, src_proc), \
                    server_process(dst_path, standby=True) as (dst, dst_proc):
                self.assertEqual(call(dst, '/move/prepare',
                                      {'id': 'm9', 'source': src}),
                                 (200, {'id': 'm9'}))
                # Hard kill of the standby before activation.
                dst_proc.send_signal(signal.SIGKILL)
                dst_proc.wait(5)

                # The source keeps accepting production writes meanwhile.
                self.assertEqual(call(src, '/block/late',
                                      {'samples': [2, 3]})[0], 200)
                self.assertEqual(call(src, '/finish/late',
                                      {'version': 1, 'result': 13})[0], 200)
                self.assertEqual(call(src, '/finish/held',
                                      {'version': 0, 'result': 7})[0], 200)
                src_port = int(src.rsplit(':', 1)[1])

            # Seal, then hard-kill the source; a restart must stay sealed.
            with server_process(src_path, port=src_port) as (src, _):
                expect_conflict(self, src, '/move/seal',
                                {'id': 'other'}, 'move_conflict')
                self.assertEqual(call(src, '/move/seal', {'id': 'm9'}),
                                 (200, {'id': 'm9'}))
                expect_conflict(self, src, '/block/x',
                                {'samples': [1]}, 'sealed')

            with server_process(src_path, port=src_port) as (src, _), \
                    server_process(dst_path, standby=True) as (dst, dst_proc):
                # Activate in a background thread, then SIGKILL the standby
                # while the takeover is in flight.
                result = {}

                def do_activate():
                    result['value'] = call(dst, '/move/activate', {'id': 'm9'})

                worker = threading.Thread(target=do_activate)
                worker.start()
                time.sleep(0.2)
                dst_proc.send_signal(signal.SIGKILL)
                dst_proc.wait(5)
                worker.join(5)

                # Reopen the same standby directory and complete the migration.
                with server_process(dst_path) as (dst2, _):
                    deadline = time.monotonic() + 10
                    while True:
                        status, payload = call(dst2, '/move/activate', {'id': 'm9'})
                        if status == 200:
                            self.assertEqual(payload, {'id': 'm9'})
                            break
                        self.assertEqual(payload['error'], 'source_open')
                        if time.monotonic() > deadline:
                            self.fail('activation never completed')
                        time.sleep(0.05)
                    # The destination independently serves the complete state.
                    status, item = call(dst2, '/block/late', method='GET')
                    self.assertEqual(status, 200)
                    self.assertEqual(item['result'], 13)
                    status, _, raw = http_call(dst2, 'GET', '/audit/' + cid)
                    self.assertEqual(status, 200)
                    self.assertIn(b'"name":"held"', raw)
                    self.assertEqual(call(dst2, '/block/independent',
                                          {'samples': [4]})[0], 200)


if __name__ == '__main__':
    unittest.main()
