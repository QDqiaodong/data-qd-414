from pathlib import Path
import hashlib
import http.client
import json
import tempfile
import unittest
from demo import local, main
from store import Conflict, NotFound, Store, AUDIT_ID_RE


class ReductionTests(unittest.TestCase):
    def test_real_http_cutover(self):
        main()

    def test_result_and_version_survive_reopen(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'measurements'
            db = Store(path)
            db.admit('a', [3, -2])
            db.switch(0)
            self.assertEqual(db.admit('b', [3, -2])['version'], 1)
            db = Store(path)
            self.assertEqual(db.admit('a', [3, -2])['version'], 0)
            self.assertEqual(db.finish('a', 0, 1)['result'], 1)
            with self.assertRaises(Conflict):
                db.finish('b', 1, 1)
            self.assertIsNone(db.get('b')['result'])
            self.assertEqual(db.finish('b', 1, 13)['result'], 13)
            with self.assertRaises(Conflict):
                db.admit('a', [3])

    def test_stale_switch_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Store(Path(tmp) / 'measurements')
            db.switch(0)
            with self.assertRaises(Conflict):
                db.switch(0)
            self.assertEqual(db.admit('after', [1])['version'], 1)


class AuditTests(unittest.TestCase):
    def test_audit_blocked_before_cutover(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Store(Path(tmp) / 'measurements')
            db.admit('held', [1, 2])
            with self.assertRaises(Conflict) as ctx:
                db.audit_create()
            self.assertEqual(str(ctx.exception), 'cutover_pending')

    def test_snapshot_freezes_results_and_replaces_credential(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Store(Path(tmp) / 'measurements')
            db.admit('a', [2, -1, 4])
            db.admit('z-held', [2, -1, 4])
            db.finish('a', 0, 5)
            db.switch(0)
            first = db.audit_create()['id']
            self.assertRegex(first, r'^[A-Za-z0-9_-]{1,64}$')
            page = db.audit_page(first)
            records = [json.loads(line) for line in page.body.splitlines()]
            self.assertEqual([r['name'] for r in records], ['a', 'z-held'])
            self.assertEqual(records[0]['result'], 5)
            self.assertIsNone(records[1]['result'])
            # Completing the live block must not mutate the frozen credential.
            db.finish('z-held', 0, 5)
            frozen = db.audit_page(first).body
            self.assertIn(b'"name":"z-held","samples":[2,-1,4],"version":0,"result":null',
                          frozen)
            # A new credential replaces the old one and sees the completed block.
            second = db.audit_create()['id']
            self.assertNotEqual(first, second)
            with self.assertRaises(NotFound):
                db.audit_page(first)
            refreshed = json.loads(db.audit_page(second).body.splitlines()[1])
            self.assertEqual(refreshed['result'], 5)
            # The new credential can be retired; the old id stays invalid.
            digest = hashlib.sha256(db.audit_page(second).body).hexdigest()
            self.assertEqual(db.retire(second, digest), {'retired': True})
            self.assertEqual(db.retire(second, digest), {'retired': True})
            with self.assertRaises(NotFound):
                db.retire(first, digest)

    def test_pagination_order_headers_and_digest_invariance(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Store(Path(tmp) / 'measurements')
            for name, samples in [('a', [1]), ('b', [2]), ('c', [3]), ('d', [4]), ('e', [5])]:
                db.admit(name, samples)
                db.finish(name, 0, sum(samples))
            db.switch(0)
            cid = db.audit_create()['id']

            p1 = db.audit_page(cid, None, '2')
            self.assertEqual([json.loads(line)['name'] for line in p1.body.splitlines()],
                             ['a', 'b'])
            self.assertEqual(p1.next_after, 'b')
            p2 = db.audit_page(cid, 'b', '2')
            self.assertEqual([json.loads(line)['name'] for line in p2.body.splitlines()],
                             ['c', 'd'])
            self.assertEqual(p2.next_after, 'd')
            p3 = db.audit_page(cid, 'd', '2')
            self.assertEqual([json.loads(line)['name'] for line in p3.body.splitlines()], ['e'])
            self.assertIsNone(p3.next_after)

            streamed = p1.body + p2.body + p3.body
            self.assertEqual(streamed, db.audit_page(cid, None, '128').body)
            one_by_one = b''.join(db.audit_page(cid, n, '1').body
                                  for n in (None, 'a', 'b', 'c', 'd'))
            self.assertEqual(one_by_one, streamed)

            digest = hashlib.sha256(streamed).hexdigest()
            with self.assertRaises(Conflict) as ctx:
                db.retire(cid, '0' * 64)
            self.assertEqual(str(ctx.exception), 'digest_mismatch')
            self.assertEqual(db.retire(cid, digest), {'retired': True})

            with self.assertRaises(NotFound):
                db.audit_page('aud-missing')
            with self.assertRaises(ValueError):
                db.audit_page(cid, None, '0')
            with self.assertRaises(ValueError):
                db.audit_page(cid, None, '129')

    def test_audit_endpoints_over_http(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Store(Path(tmp) / 'measurements')
            db.admit('held', [2, -1, 4])
            db.admit('zzz', [2, -1, 4])
            with local(db) as address:
                port = int(address.rsplit(':', 1)[1])

                def call(method, path, body=None):
                    data = None if body is None else json.dumps(body).encode()
                    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                    try:
                        conn.request(method, path, body=data,
                                     headers={'Content-Type': 'application/json'} if data else {})
                        reply = conn.getresponse()
                        return reply.status, dict(reply.getheaders()), reply.read()
                    finally:
                        conn.close()

                status, _, raw = call('POST', '/audit', {})
                self.assertEqual(status, 409)
                self.assertEqual(json.loads(raw), {'error': 'cutover_pending'})

                db.switch(0)
                status, _, raw = call('POST', '/audit', {})
                self.assertEqual(status, 200)
                cid = json.loads(raw)['id']
                self.assertIsNotNone(AUDIT_ID_RE.fullmatch(cid))

                status, headers, raw = call('GET', f'/audit/{cid}?limit=1')
                self.assertEqual(status, 200)
                self.assertEqual(headers.get('Content-Type'), 'application/x-ndjson')
                self.assertEqual(headers.get('X-Next-After'), 'held')
                self.assertEqual(raw,
                                 b'{"name":"held","samples":[2,-1,4],"version":0,"result":null}\n')
                # The next page starts strictly after the header name.
                status, headers, raw = call('GET', f'/audit/{cid}?after=held&limit=1')
                self.assertEqual(status, 200)
                self.assertIsNone(headers.get('X-Next-After'))
                self.assertEqual(raw,
                                 b'{"name":"zzz","samples":[2,-1,4],"version":0,"result":null}\n')

                digest = hashlib.sha256(raw).hexdigest()
                status, _, raw = call('POST', '/retire', {'id': cid, 'sha256': digest})
                self.assertEqual(status, 409)
                self.assertEqual(json.loads(raw), {'error': 'audit_incomplete'})

                db.finish('held', 0, 5)
                db.finish('zzz', 0, 5)
                cid2 = db.audit_create()['id']
                _, _, page = call('GET', f'/audit/{cid2}')
                digest2 = hashlib.sha256(page).hexdigest()
                status, _, raw = call('POST', '/retire', {'id': cid2, 'sha256': digest2})
                self.assertEqual(status, 200)
                self.assertEqual(json.loads(raw), {'retired': True})
                status, _, raw = call('POST', '/retire', {'id': cid2, 'sha256': digest2})
                self.assertEqual(status, 200)
                self.assertEqual(json.loads(raw), {'retired': True})

                status, _, _ = call('GET', f'/audit/{cid}')
                self.assertEqual(status, 404)


if __name__ == '__main__':
    unittest.main()
