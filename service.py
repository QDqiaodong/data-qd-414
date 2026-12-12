"""HTTP admission and independent calculation workers on a local network."""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, unquote, urlparse
from urllib.request import Request, urlopen
from store import Conflict, NotFound, Store, reduce_values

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


class RawResponse:
    """A pre-rendered HTTP entity (used for NDJSON audit pages)."""

    def __init__(self, code, body, content_type='application/x-ndjson', headers=None):
        self.code = code
        self.body = body
        self.content_type = content_type
        self.headers = headers or {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.respond()

    def do_POST(self):
        self.respond()

    def send_json(self, code, data):
        raw = json.dumps(data).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def send_raw(self, response):
        raw = response.body if isinstance(response.body, bytes) else response.body.encode()
        self.send_response(response.code)
        self.send_header('Content-Type', response.content_type)
        self.send_header('Content-Length', str(len(raw)))
        for key, value in response.headers.items():
            self.send_header(key, str(value))
        self.end_headers()
        self.wfile.write(raw)

    def respond(self):
        try:
            result = self.route()
        except NotFound as error:
            self.send_json(404, {'error': str(error)})
            return
        except KeyError:
            self.send_json(404, {'error': 'block or endpoint not found'})
            return
        except Conflict as error:
            self.send_json(409, {'error': str(error)})
            return
        except (ValueError, RecursionError) as error:
            self.send_json(400, {'error': str(error)})
            return
        except HTTPError as error:
            with error:
                self.send_json(error.code, json.load(error))
            return
        except (URLError, TimeoutError):
            self.send_json(503, {'error': 'upstream unavailable'})
            return
        except Exception:
            # Never drop the connection without a JSON error body.
            self.send_json(500, {'error': 'internal storage error'})
            return
        if isinstance(result, RawResponse):
            self.send_raw(result)
        else:
            self.send_json(200, result)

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
        parsed = urlparse(self.path)
        path = parsed.path
        if self.command == 'GET' and path == '/health':
            return {'ready': True}
        if isinstance(role, Worker):
            _, _, route = self.path.partition('/')
            action, _, name = route.partition('/')
            if self.command == 'POST' and action == 'calculate' and re.fullmatch('[A-Za-z0-9_-]{1,40}', name):
                return role.calculate(name)
            raise KeyError(route)
        if self.command == 'GET' and path == '/summary':
            return role.summary()
        if self.command == 'POST' and path == '/switch':
            return role.switch(self.body().get('expected'))
        if self.command == 'POST' and path == '/audit':
            self.body()
            return role.audit_create()
        if self.command == 'POST' and path == '/retire':
            body = self.body()
            return role.retire(body.get('id'), body.get('sha256'))
        if self.command == 'GET' and path.startswith('/audit/'):
            audit_id = unquote(path[len('/audit/'):])
            if not audit_id or '/' in audit_id:
                raise NotFound('audit credential not found')
            query = parse_qs(parsed.query, keep_blank_values=True)
            after = query.get('after', [None])[0]
            limit = query.get('limit', [None])[0]
            page = role.audit_page(audit_id, after, limit)
            headers = {'X-Next-After': page.next_after} if page.next_after is not None else {}
            return RawResponse(200, page.body, 'application/x-ndjson', headers)
        if path.startswith('/move/'):
            return self.move_route(role, path, parse_qs(parsed.query))
        _, _, route = path.partition('/')
        action, _, name = route.partition('/')
        if action == 'block':
            if self.command == 'GET':
                return role.get(name)
            return role.admit(name, self.body().get('samples'))
        if action == 'finish' and self.command == 'POST':
            body = self.body()
            return role.finish(name, body.get('version'), body.get('result'))
        raise KeyError(path)

    @staticmethod
    def param(query, key):
        value = query.get(key, [None])[0]
        if value is None:
            raise ValueError('missing parameter ' + key)
        return value

    def move_route(self, role, path, query):
        # Only stores participate in migrations; workers never expose these.
        if not isinstance(role, Store):
            raise KeyError(path)
        migration = role.migration
        if self.command == 'POST' and path == '/move/prepare':
            body = self.body()
            return migration.prepare(body.get('id'), body.get('source'))
        if self.command == 'POST' and path == '/move/seal':
            return migration.seal(self.body().get('id'))
        if self.command == 'POST' and path == '/move/activate':
            return migration.activate(self.body().get('id'))
        if self.command == 'GET' and path == '/move/probe':
            return migration.probe(self.param(query, 'id'), query.get('token', [None])[0])
        if self.command == 'GET' and path == '/move/snapshot':
            return migration.snapshot(self.param(query, 'id'))
        if self.command == 'GET' and path == '/move/seal_status':
            return migration.seal_status(self.param(query, 'id'),
                                         query.get('token', [None])[0])
        if self.command == 'GET' and path == '/move/catchup/blocks':
            return migration.catchup_blocks(
                self.param(query, 'id'), query.get('token', [None])[0],
                int(self.param(query, 'cursor')))
        if self.command == 'GET' and path == '/move/catchup/audit':
            return migration.catchup_audit(
                self.param(query, 'id'), query.get('token', [None])[0],
                int(self.param(query, 'cursor')))
        raise KeyError(path)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('role', choices=('store', 'sum', 'squares'))
    parser.add_argument('target')
    parser.add_argument('--bind', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=8080)
    parser.add_argument('--standby', action='store_true',
                        help='initialize an empty data directory as a standby station')
    args = parser.parse_args()
    backend = (Store(args.target, standby=args.standby) if args.role == 'store'
               else Worker(args.target, int(args.role == 'squares')))
    with ThreadingHTTPServer((args.bind, args.port), Handler) as server:
        server.backend = backend
        server.serve_forever()


if __name__ == '__main__':
    main()
