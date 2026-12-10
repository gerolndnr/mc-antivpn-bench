"""Offline contracts of the residential VPN cohort (bench.p2p, METHODOLOGY 6): drawing, privacy of the public file,
freshness, the overview group and the egress rule for a plugin's own detection service. No network: the API is a
local HTTP server or a fake object, and every address is a documentation address (RFC 5737)."""
import hashlib
import http.server
import ipaddress
import json
import os
import random
import tempfile
import threading
import unittest

from bench import dataset, engine, interposer, p2p

DOC = ['192.0.2.10', '192.0.2.11', '198.51.100.20', '198.51.100.21', '203.0.113.30', '203.0.113.31']


def documentation(text):
    """public_address for tests: documentation addresses count as public."""
    address = ipaddress.ip_address(text)
    return str(address)


class FakeApi:
    """Answers connects from a script; records the countries asked."""

    def __init__(self, answers, totals=None):
        self.answers, self.asked, self.signed_in = list(answers), [], 0
        self.totals = totals or {'DE': 1, 'US': 3}

    def sign_in(self):
        self.signed_in += 1

    def locations(self, ip_type='residential'):
        return dict(self.totals)

    def connect(self, country, ip_type='residential'):
        self.asked.append(country)
        if not self.answers:
            return dict(kind='quota')
        answer = self.answers.pop(0)
        return dict(answer, country=answer.get('country', country)) if answer['kind'] == 'exit' else answer


def exit_(ip, ip_type='residential'):
    return dict(kind='exit', ip=ip, ip_type=ip_type)


class X25519(unittest.TestCase):
    def test_rfc7748_vector(self):
        scalar = bytes.fromhex('a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4')
        u = bytes.fromhex('e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c')
        self.assertEqual(p2p.x25519(scalar, u).hex(), 'c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552')

    def test_public_key_is_32_bytes_base64(self):
        import base64
        self.assertEqual(len(base64.b64decode(p2p.wg_public_key())), 32)


class Draw(unittest.TestCase):
    def draw(self, api, target=10, exclude=frozenset()):
        slept = []
        clock = iter(range(0, 10 ** 6, 1))
        exits, stats = p2p.draw(api, target, random.Random(1), exclude, deadline_s=10 ** 5, clock=lambda: next(clock),
                                sleep=slept.append, address=documentation)
        return exits, stats, slept

    def test_distinct_residential_exits_on_no_other_cohort(self):
        api = FakeApi([exit_(DOC[0]), exit_(DOC[0]), exit_(DOC[1], 'hosting'), exit_(DOC[2]), dict(kind='limited', retry_after=7),
                       exit_(DOC[3]), dict(kind='failed', status=502), exit_(DOC[4])])
        exits, stats, slept = self.draw(api, target=3, exclude={DOC[2]})
        self.assertEqual([e['ip'] for e in exits], [DOC[0], DOC[3], DOC[4]])
        self.assertEqual(slept, [7])
        self.assertEqual((stats['repeat'], stats['not_residential'], stats['on_other_cohorts'], stats['limited'], stats['failed']),
                         (1, 1, 1, 1, 1))
        self.assertEqual(stats['pool'], 4)

    def test_countries_weighted_by_nodes(self):
        api = FakeApi([exit_(f'192.0.2.{i}') for i in range(1, 201)], totals={'DE': 1, 'US': 9})
        self.draw(api, target=200)
        self.assertGreater(api.asked.count('US'), 4 * api.asked.count('DE'))

    def test_quota_ends_the_draw(self):
        exits, stats, _ = self.draw(FakeApi([exit_(DOC[0]), dict(kind='quota')]), target=5)
        self.assertEqual(len(exits), 1)
        self.assertEqual(stats['quota'], 1)

    def test_not_public_addresses_are_dropped(self):
        exits, stats = p2p.draw(FakeApi([exit_('10.0.0.1'), exit_('192.0.2.1')]), 5, random.Random(1),
                                deadline_s=100, sleep=lambda s: None)
        self.assertEqual((exits, stats['not_public']), ([], 2))


class Build(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.private = os.path.join(self.dir, 'private', 'exits.jsonl')
        self.env = dict(RESIDENTIAL_VPN='on', MYST_BENCH_REFRESH_TOKEN='refresh', ARTIFACT_KEY='key-one')

    def build(self, env, api=None):
        return p2p.build(self.dir, self.private, set(), random.Random(1), env=env,
                         api=api or FakeApi([exit_(DOC[0]), exit_(DOC[4])]), sleep=lambda s: None, address=documentation)

    def test_off_without_switch_sign_in_or_key(self):
        self.assertIn('off', self.build({})['skipped'])
        self.assertIn('MYST_BENCH_REFRESH_TOKEN', self.build(dict(self.env, MYST_BENCH_REFRESH_TOKEN=''))['skipped'])
        self.assertIn('ARTIFACT_KEY', self.build(dict(self.env, ARTIFACT_KEY=''))['skipped'])
        self.assertFalse(os.path.exists(self.private))

    def test_refused_sign_in_is_reported(self):
        class Refused(FakeApi):
            def sign_in(self):
                raise p2p.SignInNeeded('refresh refused: HTTP 400')
        self.assertIn('sign-in was refused', self.build(self.env, Refused([]))['skipped'])

    def test_public_file_has_keyed_ids_and_no_address(self):
        entry = self.build(self.env)
        self.assertEqual(entry['count'], 2)
        public_text = open(os.path.join(self.dir, 'residential_vpn.public.jsonl')).read()
        for ip in (DOC[0], DOC[4]):
            self.assertNotIn(ip, public_text)
            # A plain hash of the address would let anyone reverse it by trying all addresses.
            self.assertNotIn(hashlib.sha256(ip.encode()).hexdigest()[:12], public_text)
        public = [json.loads(line) for line in public_text.splitlines()]
        private = [json.loads(line) for line in open(self.private)]
        self.assertEqual([p['id'] for p in public], [p['id'] for p in private])
        self.assertEqual({p['ip'] for p in private}, {DOC[0], DOC[4]})
        self.assertTrue(all(p['cohort'] == 'residential_vpn' and p['label'] == 'vpn' and p['sealed'] for p in public))
        self.assertEqual(entry['sha256_private'], hashlib.sha256(open(self.private, 'rb').read()).hexdigest())
        # Another key, other ids.
        other = p2p.stable_id(DOC[0], p2p.id_key('key-two'))
        self.assertNotIn(other, public_text)


class LoadedForRuns(unittest.TestCase):
    """dataset.residential_vpn_items: the decrypted file only when its hash matches the version's manifest."""

    def setUp(self):
        self.saved = (dataset.V2, dataset.PRIVATE_DIR)
        dataset.V2, dataset.PRIVATE_DIR = tempfile.mkdtemp(), tempfile.mkdtemp()
        self.version = '2099-01-02'
        os.makedirs(os.path.join(dataset.V2, self.version))
        entry = p2p.build(os.path.join(dataset.V2, self.version), dataset.residential_vpn_private_path(self.version), set(),
                          random.Random(1), env=dict(RESIDENTIAL_VPN='on', MYST_BENCH_REFRESH_TOKEN='r', ARTIFACT_KEY='k'),
                          api=FakeApi([exit_(DOC[1])]), sleep=lambda s: None, address=documentation)
        json.dump(dict(residential_vpn=entry), open(os.path.join(dataset.V2, self.version, 'manifest.json'), 'w'))

    def tearDown(self):
        dataset.V2, dataset.PRIVATE_DIR = self.saved

    def test_items_with_matching_hash(self):
        self.assertEqual([i['ip'] for i in dataset.residential_vpn_items(self.version)], [DOC[1]])
        self.assertEqual([i['cohort'] for i in dataset.public_items(self.version)], ['residential_vpn'])

    def test_none_without_the_file_and_stop_on_a_wrong_one(self):
        path = dataset.residential_vpn_private_path(self.version)
        with open(path, 'a') as handle:
            handle.write('{}\n')
        with self.assertRaises(SystemExit):
            dataset.residential_vpn_items(self.version)
        os.remove(path)
        self.assertEqual(dataset.residential_vpn_items(self.version), [])


class FreshAndApart(unittest.TestCase):
    """An exit drawn more than a day before a run counts for no one; the cohort has its own overview group."""

    def setUp(self):
        self.saved = (dataset.V2, os.environ.get('BENCH_FRESHNESS'))
        dataset.V2 = tempfile.mkdtemp()
        os.environ['BENCH_FRESHNESS'] = 'off'
        self.version = '2099-02-03'
        os.makedirs(os.path.join(dataset.V2, self.version))
        with open(os.path.join(dataset.V2, self.version, 'residential_vpn.public.jsonl'), 'w') as handle:
            for sid, drawn in (('residential_vpn-aaaa', '2099-02-03T00:10:00+00:00'), ('residential_vpn-bbbb', '2099-02-01T23:00:00+00:00')):
                handle.write(json.dumps(dict(id=sid, cohort='residential_vpn', label='vpn', source='mysterium',
                                             evidence=dict(drawn_at=drawn))) + '\n')

    def tearDown(self):
        dataset.V2 = self.saved[0]
        if self.saved[1] is None:
            os.environ.pop('BENCH_FRESHNESS', None)
        else:
            os.environ['BENCH_FRESHNESS'] = self.saved[1]

    def test_stale_exit_left_out_and_cohort_counted_apart(self):
        from bench import freshness, overview
        self.assertEqual(list(freshness.residential_vpn_stale('2099-02-03T06:00:00+00:00', self.version)), ['residential_vpn-bbbb'])
        run = os.path.join(tempfile.mkdtemp(), 'run')
        os.makedirs(os.path.join(run, 'detection'))
        json.dump(dict(products=['foxgate'], environment=dict(started='2099-02-03T06:00:00+00:00', dataset=self.version)),
                  open(os.path.join(run, 'manifest.json'), 'w'))
        rows = [dict(subject=sid, cohort='residential_vpn', label='vpn', attempt=0, products={'foxgate': dict(blocked=True)})
                for sid in ('residential_vpn-aaaa', 'residential_vpn-bbbb')]
        json.dump(dict(profile='enforce', rows=rows), open(os.path.join(run, 'detection', 'enforce.json'), 'w'))
        det = overview.detection([run])
        self.assertEqual(det['cohorts']['residential_vpn'], dict(n=1, blocked={'foxgate': 1}))
        self.assertEqual(det['stale'], {'residential_vpn': 1})
        self.assertEqual(overview.stale_note(det['stale']), '1 residential VPN exit')
        self.assertNotIn('residential_vpn', [c for c, _ in overview.CATCH + overview.SPARE])


class OwnDetectionService(unittest.TestCase):
    """A plugin's detection service on its otherwise blocked cloud host: the declared paths are recorded, the rest of
    the host stays blocked, and plugins without the declaration change nothing."""

    def test_declared_paths_go_ahead_of_telemetry(self):
        adapter = dict(lookup_egress=[dict(hosts=['api.connectionguard.net'], paths=['/v1/installs', '/v1/intel/addresses'])])
        box = interposer.Interposer(tempfile.mkdtemp())
        box.configure(engine.measurement_rules(lookups=engine.lookup_egress([adapter, {}])))
        self.assertEqual(box.rule_for('api.connectionguard.net', '/v1/intel/addresses')['action'], 'record')
        self.assertEqual(box.rule_for('api.connectionguard.net', '/v1/installs')['action'], 'record')
        self.assertEqual(box.rule_for('api.connectionguard.net', '/v1/sync')['action'], 'deny')
        box.configure(engine.measurement_rules(lookups=engine.lookup_egress([{}])))
        self.assertEqual(box.rule_for('api.connectionguard.net', '/v1/intel/addresses')['action'], 'deny')


class ApiOverHttp(unittest.TestCase):
    """bench.p2p.Api against a local server speaking the operator API's shapes."""

    def setUp(self):
        calls = self.calls = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def answer(self, status, body):
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                calls.append(('POST', self.path, body, self.headers.get('Authorization')))
                if self.path == '/oauth/token':
                    if body['refresh_token'] == 'refused':
                        return self.answer(400, dict(error='invalid_grant'))
                    return self.answer(200, dict(access_token=f'access-{len(calls)}', refresh_token='rotated', expires_in=3600))
                if self.path == '/connection/connect':
                    if sum(1 for c in calls if c[1] == '/connection/connect') == 1:
                        return self.answer(401, dict(error='expired'))
                    return self.answer(200, dict(exit_ip='203.0.113.77', ip_type='residential', country='de'))
                self.answer(404, {})

            def do_GET(self):
                calls.append(('GET', self.path, None, self.headers.get('Authorization')))
                if self.path.startswith('/connection/config/locations'):
                    return self.answer(200, [dict(country='DE', total=5, is_available=True), dict(country='FR', total=0),
                                             dict(country='GB', total=3, is_available=False)])
                if self.path.startswith('/connection/disconnect'):
                    return self.answer(200, {})
                self.answer(404, {})

        self.server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.base = f'http://127.0.0.1:{self.server.server_address[1]}'

    def tearDown(self):
        self.server.shutdown()

    def test_sign_in_locations_connect_disconnect(self):
        api = p2p.Api('refresh', base=self.base)
        api.sign_in()
        self.assertEqual(api.locations(), {'DE': 5})
        result = api.connect('DE')
        self.assertEqual(result, dict(kind='exit', ip='203.0.113.77', ip_type='residential', country='DE'))
        connect = [c for c in self.calls if c[1] == '/connection/connect'][-1]
        self.assertEqual((connect[2]['os_version'], connect[2]['ip_type'], connect[2]['country']), ('mc-antivpn-bench', 'residential', 'DE'))
        # The expired access token was renewed with the same refresh token (the old one stays valid).
        refreshes = [c for c in self.calls if c[1] == '/oauth/token']
        self.assertEqual([c[2]['refresh_token'] for c in refreshes], ['refresh', 'refresh'])
        self.assertTrue(any(c[1].startswith('/connection/disconnect?public_key=') for c in self.calls))

    def test_refused_refresh_token(self):
        with self.assertRaises(p2p.SignInNeeded):
            p2p.Api('refused', base=self.base).sign_in()


if __name__ == '__main__':
    unittest.main()
