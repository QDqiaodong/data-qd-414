from pathlib import Path
import tempfile
import unittest
from demo import main
from store import Conflict, Store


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
