"""HTTP admission and independent calculation workers on a local network."""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from store import Conflict, Store, reduce_values


def request(address, route, body=None):
    payload = None if body is None else json.dumps(body).encode()
    with urlopen(Request('http://' + address + route, data=payload), timeout=4) as reply:
        return json.load(reply)


class Worker:
    def __init__(self, address, version):
        self.address, self.version = address, version

    def calculate(self, name):
        item = request(self.address, '/block/' + name)
        if item['version'] != self.version:
            raise Conflict('block assigned to another reduction version')
        result = reduce_values(self.version, item['samples'])
        return request(self.address, '/finish/' + name, {'version': self.version, 'result': result})


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.respond()

    def do_POST(self):
        self.respond()

    def respond(self):
        try:
            data, code = self.route(), 200
        except KeyError:
            data, code = {'error': 'block or endpoint not found'}, 404
        except Conflict as error:
            data, code = {'error': str(error)}, 409
        except (ValueError, RecursionError) as error:
            data, code = {'error': str(error)}, 400
        except HTTPError as error:
            with error:
                data, code = json.load(error), error.code
        except (URLError, TimeoutError):
            data, code = {'error': 'upstream unavailable'}, 503
        raw = json.dumps(data).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def body(self):
        length = int(self.headers.get('Content-Length', '0'))
        if not 1 <= length <= 4096:
            raise ValueError('invalid request length')
        body = json.loads(self.rfile.read(length))
        if not isinstance(body, dict):
            raise ValueError('expected object')
        return body

    def route(self):
        role = self.server.backend
        if self.command == 'GET' and self.path == '/health':
            return {'ready': True}
        _, _, route = self.path.partition('/')
        action, _, name = route.partition('/')
        if isinstance(role, Worker):
            if self.command == 'POST' and action == 'calculate' and re.fullmatch('[A-Za-z0-9_-]{1,40}', name):
                return role.calculate(name)
        else:
            if self.command == 'GET' and self.path == '/summary':
                return role.summary()
            if self.command == 'POST' and action == 'switch':
                return role.switch(self.body().get('expected'))
            if action == 'block':
                if self.command == 'GET':
                    return role.get(name)
                return role.admit(name, self.body().get('samples'))
            if action == 'finish' and self.command == 'POST':
                body = self.body()
                return role.finish(name, body.get('version'), body.get('result'))
        raise KeyError(route)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('role', choices=('store', 'sum', 'squares'))
    parser.add_argument('target')
    parser.add_argument('--bind', default='127.0.0.1')
    args = parser.parse_args()
    backend = Store(args.target) if args.role == 'store' else Worker(args.target, int(args.role == 'squares'))
    with ThreadingHTTPServer((args.bind, 8080), Handler) as server:
        server.backend = backend
        server.serve_forever()


if __name__ == '__main__':
    main()
