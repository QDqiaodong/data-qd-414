from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from http.server import ThreadingHTTPServer
from pathlib import Path
import sys
import tempfile
from threading import Barrier, Thread
import time
from urllib.error import HTTPError, URLError
from service import Handler, Worker, request
from store import Store


def ready(address):
    deadline = time.monotonic() + 8
    while True:
        try:
            return request(address, '/health')
        except (URLError, TimeoutError):
            if time.monotonic() >= deadline:
                raise
            time.sleep(.05)


def scenario(store, old, new):
    for address in (store, old, new):
        ready(address)
    def submit(name):
        return request(store, '/block/' + name, {'samples': [2, -1, 4]})
    held = submit('held')
    assert held['version'] == 0
    barrier = Barrier(5, timeout=6)
    def produce(worker):
        barrier.wait()
        return [(f'{worker}-{n}', submit(f'{worker}-{n}')) for n in range(8)]
    with ThreadPoolExecutor(max_workers=4) as pool:
        jobs = [pool.submit(produce, worker) for worker in range(4)]
        barrier.wait()
        assert request(store, '/switch', {'expected': 0}) == {'version': 1}
        receipts = dict(pair for job in jobs for pair in job.result(timeout=12))
    receipts['held'] = held
    receipts['after'] = submit('after')
    assert receipts['after']['version'] == 1
    counts = [sum(item['version'] == version for item in receipts.values()) for version in (0, 1)]
    assert request(store, '/summary') == [{'version': version, 'admitted': count,
                                          'completed': 0, 'total': 0} for version, count in enumerate(counts)]
    try:
        request(new, '/calculate/held', {})
    except HTTPError as error:
        with error:
            assert error.code == 409
    else:
        raise AssertionError('wrong worker accepted')
    for name, item in receipts.items():
        version = item['version']
        got = request((old, new)[version], '/calculate/' + name, {})
        assert got == {**item, 'result': (5, 21)[version]}
        assert request(store, '/block/' + name) == got
    assert len(receipts) == 34
    assert request(store, '/summary') == [{'version': version, 'admitted': count,
                                          'completed': count, 'total': count * (5, 21)[version]}
                                         for version, count in enumerate(counts)]
    print('34 measurement blocks preserved exact original sum or sum of squares; old block refused by new worker')


@contextmanager
def local(backend):
    with ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server:
        server.backend = backend
        thread = Thread(target=server.serve_forever, kwargs={'poll_interval': .02})
        thread.start()
        try:
            yield f'127.0.0.1:{server.server_port}'
        finally:
            server.shutdown()
            thread.join()


def main(addresses=()):
    if len(addresses) == 3:
        scenario(*addresses)
    elif not addresses:
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            store = stack.enter_context(local(Store(Path(tmp) / 'measurements')))
            workers = [stack.enter_context(local(Worker(store, version))) for version in (0, 1)]
            scenario(store, *workers)
    else:
        raise SystemExit('usage: demo.py [STORE OLD NEW]')


if __name__ == '__main__':
    main(sys.argv[1:])
