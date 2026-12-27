"""Offline contracts: protocol encoding, interposer fairness rules, dataset privacy.

These run without Docker, servers or network (CI job `contracts`).
"""
import asyncio
import contextlib
import glob
import gzip
import hashlib
import io
import ipaddress
import json
import os
import struct
import tempfile
import unittest
import urllib.error
import zipfile
from unittest import mock

from bench import dataset, engine, interposer, mcclient

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PUBLIC = os.path.join(ROOT, 'datasets', 'detection-v1', 'dataset.public.jsonl')
MANIFEST = os.path.join(ROOT, 'datasets', 'detection-v1', 'manifest.json')


class Protocol(unittest.TestCase):
    def test_varint_round_trip(self):
        for value in (0, 1, 127, 128, 255, 25565, 2097151, 2147483647):
            self.assertEqual(mcclient.read_varint_bytes(mcclient.varint(value))[0], value)

    def test_negative_varint_is_five_bytes(self):
        self.assertEqual(len(mcclient.varint(-1)), 5)

    def test_proxy_v2_ipv4_header(self):
        header = mcclient.proxy_v2_header('203.0.113.9', 40000, 25600)
        self.assertTrue(header.startswith(b'\r\n\r\n\x00\r\nQUIT\n'))
        self.assertEqual(header[12], 0x21)          # v2, PROXY command
        self.assertEqual(header[13], 0x11)          # TCP over IPv4
        length = struct.unpack('>H', header[14:16])[0]
        self.assertEqual(length, 12)
        self.assertEqual(header[16:20], ipaddress.ip_address('203.0.113.9').packed)

    def test_proxy_v2_ipv6_header(self):
        header = mcclient.proxy_v2_header('2001:db8::5', 40000, 25600)
        self.assertEqual(header[13], 0x21)
        self.assertEqual(struct.unpack('>H', header[14:16])[0], 36)

    def test_offline_uuid_matches_vanilla(self):
        # Vanilla: UUID.nameUUIDFromBytes("OfflinePlayer:Notch") = b50ad385-829d-3141-a216-7e7d7539ba7f
        self.assertEqual(str(mcclient.offline_uuid('Notch')), 'b50ad385-829d-3141-a216-7e7d7539ba7f')

    def test_text_of_component(self):
        raw = json.dumps({'text': 'Blocked: ', 'extra': [{'text': 'VPN'}]})
        self.assertEqual(mcclient.text_of(raw), 'Blocked: VPN')


class Interposer(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.proxy = interposer.Interposer(self.tmp.name, dict(
            proxycheck=dict(canary='111111-222222-333333-444444', value='REALKEY-000', hosts=['proxycheck.io'])))

    def tearDown(self):
        self.proxy.events.close()
        self.proxy.store.db.close()
        self.tmp.cleanup()

    def request(self, target, headers=(), body=b''):
        return interposer.Request('GET', target, 'HTTP/1.1', list(headers), body)

    def test_canary_and_real_key_share_one_cache_key(self):
        canary = self.proxy.canonical('https', 'proxycheck.io', self.request('/v2/1.2.3.4?key=111111-222222-333333-444444'))
        real = self.proxy.canonical('https', 'proxycheck.io', self.request('/v2/1.2.3.4?key=REALKEY-000'))
        self.assertEqual(canary[0], real[0])
        self.assertNotIn('REALKEY', canary[0])
        self.assertNotIn('111111-222222', canary[0])

    def test_template_key_abstracts_subject(self):
        a = self.proxy.canonical('http', 'ip-api.com', self.request('/json/1.2.3.4?fields=proxy'))
        b = self.proxy.canonical('http', 'ip-api.com', self.request('/json/5.6.7.8?fields=proxy'))
        self.assertNotEqual(a[0], b[0])
        self.assertEqual(a[1], b[1])
        self.assertEqual(a[2], '1.2.3.4')

    def test_ipv6_subject_detected_in_path(self):
        key = self.proxy.canonical('https', 'x.test', self.request('/check/2001:db8::7'))
        self.assertEqual(key[2], '2001:db8::7')

    def test_real_key_only_injected_for_owner_host(self):
        raw = '/v2/1.2.3.4?key=111111-222222-333333-444444'
        self.assertIn('REALKEY-000', self.proxy.inject('proxycheck.io', raw))
        self.assertNotIn('REALKEY-000', self.proxy.inject('evil.example', raw))

    def test_leak_detection_reports_foreign_host(self):
        self.assertEqual(self.proxy.canaries_in('?k=111111-222222-333333-444444'), ['proxycheck'])
        self.assertFalse(self.proxy.secret_allowed('proxycheck', 'evil.example'))

    def test_redaction_removes_real_key(self):
        self.assertNotIn('REALKEY-000', self.proxy.redact('url?key=REALKEY-000'))

    def test_quota_normalisation_only_when_missing(self):
        rule = dict(add_query_if_missing=dict(key='proxycheck'))
        keyless = self.proxy.upstream_request('proxycheck.io', self.request('/v2/1.2.3.4?vpn=1'), rule)
        self.assertIn(b'key=REALKEY-000', keyless)
        keyed = self.proxy.upstream_request('proxycheck.io',
                                            self.request('/v2/1.2.3.4?vpn=1&key=111111-222222-333333-444444'), rule)
        self.assertEqual(keyed.count(b'key='), 1)

    def test_conditional_headers_never_reach_upstream(self):
        request = self.request('/list.txt', headers=[('If-None-Match', '"abc"'), ('If-Modified-Since', 'x')])
        raw = self.proxy.upstream_request('raw.githubusercontent.com', request)
        self.assertNotIn(b'If-None-Match', raw)
        self.assertNotIn(b'If-Modified-Since', raw)

    def test_emulated_quota_limits_per_window(self):
        rule = dict(name='q', quota=dict(limit=2, window_s=60))
        self.assertEqual([self.proxy.over_quota(rule, 'ip-api.com') for _ in range(3)], [False, False, True])
        self.assertFalse(self.proxy.over_quota(rule, 'other.host'))

    def test_rules_first_match_wins(self):
        self.proxy.configure(dict(default='record', rules=[dict(name='a', hosts=['*.bstats.org'], action='deny')]))
        self.assertEqual(self.proxy.rule_for('x.bstats.org')['action'], 'deny')
        self.assertEqual(self.proxy.rule_for('proxycheck.io')['action'], 'record')

    def test_store_round_trip(self):
        answer = dict(status=200, reason='OK', headers=[('Content-Type', 'application/json')], body=b'{}',
                      upstream_ms=12.0)
        self.proxy.store.put('k', 't', 'h', answer, '1.2.3.4')
        self.assertEqual(self.proxy.store.get('k')['body'], b'{}')
        self.assertEqual(self.proxy.store.template('t', '1.2.3.4')['status'], 200)

    def test_single_flight_records_once(self):
        calls = []

        async def fake_forward(*_args, **_kwargs):
            calls.append(1)
            await asyncio.sleep(0.05)
            return dict(status=200, reason='OK', headers=[], body=b'{"proxy":"no"}', upstream_ms=50.0)
        self.proxy.forward = fake_forward
        self.proxy.configure(dict(default='record', rules=[], replay_latency='none'))
        request = self.request('/v2/9.9.9.9')

        async def run():
            contexts = [self.proxy.prepare(request, 'https', 'proxycheck.io', 443, 'c') for _ in range(5)]
            return await asyncio.gather(*[self.proxy.decide(ctx, request, 'https', 443) for ctx in contexts])
        answers = asyncio.run(run())
        self.assertEqual(len(calls), 1)
        self.assertTrue(all(a[0]['body'] == b'{"proxy":"no"}' for a in answers))


class MissingTemplateShape(unittest.TestCase):
    """A request shape the reference join did not produce is recorded once, live, about the reference address."""
    REFERENCE = '192.0.2.1'

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.proxy = interposer.Interposer(self.tmp.name)
        self.proxy.configure(dict(default='deny', replay_latency='none', rules=[
            dict(name='template-x', hosts=['marvinmc.example'], action='template', reference_ip=self.REFERENCE,
                 record_missing=True)]))
        self.sent = []

    def tearDown(self):
        self.proxy.events.close()
        self.proxy.store.db.close()
        self.tmp.cleanup()

    def answer_with(self, status, body=b'false'):
        async def fake_forward(_scheme, _host, _port, request, **_kwargs):
            self.sent.append(request)
            return dict(status=status, reason='X', headers=[], body=body, upstream_ms=40.0)
        self.proxy.forward = fake_forward

    def ask(self, target, headers=()):
        request = interposer.Request('GET', target, 'HTTP/1.1', [('Host', 'marvinmc.example'), *headers], b'')
        ctx = self.proxy.prepare(request, 'https', 'marvinmc.example', 443, 'c')
        return asyncio.run(self.proxy.decide(ctx, request, 'https', 443))

    def test_shape_is_recorded_about_the_reference_and_then_templated(self):
        self.answer_with(200, b'{"ip":"192.0.2.1","proxy":false}')
        answer, source = self.ask('/proxy/?ip=%2F198.51.100.7&v=2')
        self.assertEqual(source, 'template-recorded')
        self.assertEqual(answer['body'], b'{"ip":"198.51.100.7","proxy":false}')
        self.assertEqual(self.sent[0].target, '/proxy/?ip=%2F192.0.2.1&v=2')
        answer, source = self.ask('/proxy/?ip=%2F203.0.113.9&v=2')
        self.assertEqual((source, len(self.sent)), ('template', 1))
        self.assertEqual(answer['body'], b'{"ip":"203.0.113.9","proxy":false}')

    def test_subject_never_reaches_the_live_service(self):
        self.answer_with(200)
        self.assertEqual(self.ask('/proxy/?ip=198.51.100.7', headers=[('X-Forwarded-For', '198.51.100.7')]), (None, None))
        self.assertEqual(self.ask('/proxy/?ip=198.51.100.7&peer=203.0.113.9'), (None, None))
        self.assertEqual(self.sent, [])

    def test_a_failed_recording_pauses_and_is_not_stored(self):
        self.answer_with(503)
        self.assertEqual(self.ask('/proxy/?ip=198.51.100.7'), (None, None))
        self.assertEqual(self.ask('/proxy/?ip=198.51.100.8'), (None, None))
        self.assertEqual(len(self.sent), 1)
        self.assertIsNone(self.proxy.store.template(self.proxy.canonical(
            'https', 'marvinmc.example', interposer.Request('GET', '/proxy/?ip=198.51.100.7', 'HTTP/1.1', [], b''))[1],
            self.REFERENCE))

    def test_only_rules_that_ask_for_it_record(self):
        self.answer_with(200)
        self.proxy.configure(dict(default='deny', replay_latency='none', rules=[
            dict(name='t', hosts=['marvinmc.example'], action='template', reference_ip=self.REFERENCE)]))
        self.assertEqual(self.ask('/proxy/?ip=198.51.100.7'), (None, None))
        self.assertEqual(self.sent, [])

    def test_rebase_refuses_a_second_address_and_handles_ipv6(self):
        request = interposer.Request('GET', '/q?ip=1.2.3.4&net=11.2.3.45', 'HTTP/1.1', [], b'')
        self.assertIsNone(interposer.rebase(request, '1.2.3.4', self.REFERENCE))
        request = interposer.Request('GET', '/q/2001:db8::7?x=1', 'HTTP/1.1', [], b'{"ip":"2001:db8::7"}')
        rebased = interposer.rebase(request, '2001:db8::7', self.REFERENCE)
        self.assertEqual((rebased.target, rebased.body), ('/q/192.0.2.1?x=1', b'{"ip":"192.0.2.1"}'))

    def test_miss_shapes_are_published_without_addresses(self):
        from bench import heavy
        events = [dict(host='marvinmc.example', method='GET', scheme='https', source='missing', subject_ip='198.51.100.7',
                       target='/proxy/?ip=%2F198.51.100.7&from=203.0.113.9'),
                  dict(host='marvinmc.example', method='GET', scheme='https', source='template-recorded',
                       subject_ip='198.51.100.8', target='/proxy/?ip=198.51.100.8')]
        summary = heavy.summarize([], events, ['marvinmc.example'])
        self.assertEqual(summary['template_misses'], {'marvinmc.example': 1})
        self.assertEqual(summary['template_recorded'], {'marvinmc.example': 1})
        self.assertEqual(summary['template_miss_shapes'],
                         {'marvinmc.example': {'GET https://marvinmc.example/proxy/?ip=/{IP}&from={ADDR}': 1}})

    def test_template_rules_record_missing_shapes(self):
        from bench import heavy
        rules = heavy.template_rules(dict(lookup_hosts=['marvinmc.dev']), self.REFERENCE)['rules']
        self.assertTrue(all(r.get('record_missing') for r in rules if r.get('action') == 'template'))


class Fairness(unittest.TestCase):
    def test_fallback_services_get_their_own_template_reference(self):
        from bench import heavy
        adapter = dict(lookup_hosts=['proxycheck.io', 'api.ipquery.io', 'ip-api.com'])
        rules = heavy.template_rules(adapter, '192.0.2.1', {'api.ipquery.io': '192.0.2.2'})['rules']
        by_name = {r['name']: r for r in rules}
        self.assertEqual(by_name['template-api.ipquery.io']['reference_ip'], '192.0.2.2')
        self.assertEqual(by_name['template-proxycheck.io']['reference_ip'], '192.0.2.1')
        # Published free-tier quotas still apply to their host.
        self.assertIn('quota', by_name['template-ip-api.com'])
        self.assertNotIn('quota', by_name['template-api.ipquery.io'])

    def test_measurement_rules_block_telemetry_and_updates_for_everyone(self):
        rules = engine.measurement_rules()
        hosts = {h for rule in rules['rules'] if rule['action'] == 'deny' for h in rule['hosts']}
        for host in ('bstats.org', 'sentry.io', 'api.connectionguard.net', 'api.github.com', 'hub.spigotmc.org'):
            self.assertIn(host, hosts)

    def test_profiles_resolve_for_every_product(self):
        for product in ('connection-guard', 'foxgate', 'foxgate-pre12', 'proxyshield', 'proxyshield-310', 'proxyshield-320', 'vpnguard'):
            adapter = json.load(open(os.path.join(ROOT, 'products', product + '.json')))
            for profile in ('shipped', 'enforce', 'proxycheck_key', 'free_keys'):
                engine.profile_edits(adapter, profile)
            self.assertEqual(set(adapter['pins']), {'paper', 'folia', 'velocity', 'bungee'})

    def test_every_product_gets_the_same_free_keys(self):
        for product in ('connection-guard', 'foxgate', 'foxgate-pre12', 'proxyshield', 'proxyshield-310', 'proxyshield-320', 'vpnguard'):
            adapter = json.load(open(os.path.join(ROOT, 'products', product + '.json')))
            values = json.dumps(engine.profile_edits(adapter, 'free_keys'))
            self.assertIn('{canary:proxycheck}', values)
            self.assertIn('{canary:vpnapi}', values)

    def test_canaries_are_format_compatible(self):
        canaries = engine.make_canaries(seed=1)
        self.assertRegex(canaries['proxycheck'], r'^\d{6}-\d{6}-\d{6}-\d{6}$')
        self.assertRegex(canaries['vpnapi'], r'^[0-9a-f]{32}$')


class Dataset(unittest.TestCase):
    def setUp(self):
        self.items = [json.loads(line) for line in open(PUBLIC)]

    def test_no_volunteer_address_is_published(self):
        for item in self.items:
            if item['source'] == 'ripe-atlas':
                self.assertNotIn('ip', item)
                self.assertIn('probe_id', item['rebuild'])

    def test_counts_match_manifest(self):
        manifest = json.load(open(MANIFEST))
        counts = {}
        for item in self.items:
            counts[item['cohort']] = counts.get(item['cohort'], 0) + 1
        self.assertEqual(counts, manifest['counts'])

    def test_every_item_has_provenance(self):
        manifest = json.load(open(MANIFEST))
        for item in self.items:
            self.assertIn(item['label'], ('vpn', 'tor', 'proxy', 'non_vpn'))
            self.assertTrue(item['source'])
        for name, source in manifest['sources'].items():
            self.assertRegex(source['sha256'], r'^[0-9a-f]{64}$', name)

    def test_ids_unique_and_no_duplicate_addresses(self):
        ids = [i['id'] for i in self.items]
        self.assertEqual(len(ids), len(set(ids)))
        published = [i['ip'] for i in self.items if 'ip' in i]
        self.assertEqual(len(published), len(set(published)))

    def test_labels_never_come_from_detection_providers(self):
        allowed = {'mullvad', 'nordvpn', 'pia', 'ivpn', 'surfshark', 'torproject-bulk-exit-list',
                   'checked-public-proxy-lists', 'ripe-atlas'}
        self.assertTrue({i['source'] for i in self.items} <= allowed)

    def test_spread_is_deterministic(self):
        candidates = [dict(ip=f'198.51.{i}.{j}', country=str(i % 5)) for i in range(20) for j in range(1, 4)]
        a = dataset.spread(candidates, 10, __import__('random').Random(7))
        b = dataset.spread(candidates, 10, __import__('random').Random(7))
        self.assertEqual([x['ip'] for x in a], [x['ip'] for x in b])
        self.assertEqual(len({dataset.slash24(x['ip']) for x in a}), 10)


if __name__ == '__main__':
    unittest.main()


class Analysis(unittest.TestCase):
    def test_wilson_interval(self):
        from bench import report
        low, high = report.wilson(45, 50)
        self.assertAlmostEqual(low, 0.786, places=2)
        self.assertAlmostEqual(high, 0.957, places=2)
        self.assertEqual(report.wilson(0, 0), (None, None))

    def test_error_attribution_stays_inside_one_entry(self):
        adapter = dict(data_dir={'paper': 'ConnectionGuard'}, id='connection-guard', name='Connection Guard')
        console = '\n'.join([
            '[12:00:00 ERROR]: [PaperVersionFetcher] Error while parsing version list',
            'java.net.SocketException: Unexpected end of file',
            '\tat java.base/sun.net.www.http.HttpClient.parseHTTP(HttpClient.java:735)',
            '[12:00:01 INFO]: [ConnectionGuard] Enabling ConnectionGuard v0.5.0',
            '[12:00:02 ERROR]: Error occurred while enabling ConnectionGuard v0.5.0',
            '\tat com.github.gerolndnr.connectionguard.spigot.Plugin.onEnable(Plugin.java:1)',
            '[12:00:03 ERROR]: [OtherPlugin] broke',
        ])
        console += '\n[12:00:04 ERROR]: Failed to request yggdrasil public key\n\tat sun.net.www.protocol.http.HttpURLConnection.getInputStream(X.java:1)'
        hits = engine.product_errors(console, adapter, 'paper')
        self.assertEqual(len(hits), 1)
        self.assertIn('enabling ConnectionGuard', hits[0])

    def test_list_parser_accepts_common_formats(self):
        from bench import heavy
        nets = heavy.parse_list(b'# comment\n1.2.3.4\n5.6.7.0/24\nsocks5://9.9.9.9:1080\n10.0.0.1:8080\n2001:db8::/32\nbad\n')
        self.assertEqual([str(n) for n in nets], ['1.2.3.4/32', '5.6.7.0/24', '9.9.9.9/32', '10.0.0.1/32',
                                                  '2001:db8::/32'])


class Publication(unittest.TestCase):
    def test_public_logs_mask_addresses_but_not_timestamps(self):
        from bench.__main__ import Recorder
        recorder = Recorder.__new__(Recorder)
        recorder.subject_map, recorder._sorted = {'203.0.113.5': '<tor-0001>'}, ['203.0.113.5']
        text = recorder.redact('[14:29:23 INFO] 203.0.113.5 joined; 95.43.29.52:1 /[2a02:6ea0::7]:2 127.0.0.1 1.21.11')
        self.assertEqual(text, '[14:29:23 INFO] <tor-0001> joined; <ip>:1 /[<ip6>]:2 127.0.0.1 1.21.11')

    def test_java_ipv6_spelling_maps_to_subject_id(self):
        from bench.__main__ import address_forms
        self.assertIn('2a02:6ea0:2901:0:0:0:0:7', address_forms('2a02:6ea0:2901::7'))

    def test_synthetic_subjects_avoid_volunteer_networks(self):
        from bench import heavy
        items = [dict(cohort='residential', ip=f'84.{i}.10.20') for i in range(20)]
        own = {dataset.slash24(i['ip']) for i in items}
        for subject in heavy.synthetic_subjects(items, 200, 1):
            self.assertNotIn(dataset.slash24(subject['ip']), own)


class Providers(unittest.TestCase):
    """Family `providers`: answer parsing, quota handling and chain replay, without network."""

    def setUp(self):
        from bench import providers
        self.p = providers

    def test_verdicts_follow_the_plugins_reading(self):
        p = self.p
        self.assertEqual(p.parse_zowi(b'{"security":{"vpn":true,"proxy":false,"tor":false,"hosting":true}}', '')['verdict'], p.POSITIVE)
        # Hosting alone is review evidence: the chain asks the next service.
        self.assertEqual(p.parse_zowi(b'{"security":{"vpn":false,"proxy":false,"tor":false,"hosting":true}}', '')['verdict'], p.UNKNOWN)
        self.assertEqual(p.parse_zowi(b'{"security":{"vpn":false,"proxy":false,"tor":false,"hosting":false}}', '')['verdict'], p.NEGATIVE)
        self.assertIsNone(p.parse_zowi(b'{"error":"limit"}', ''))
        zowi = next(x for x in p.SERVICES if x.id == 'zowi')
        self.assertEqual(zowi.url('203.0.113.9', ''), 'https://api.zowi.gay/203.0.113.9?key=&feature=security')
        self.assertEqual(p.parse_letter('Y', 'N')(b'Y\n', '')['verdict'], p.POSITIVE)
        self.assertIsNone(p.parse_letter('Y', 'N')(b'<html>', ''))
        self.assertEqual(p.parse_ipapi(b'{"status":"success","proxy":false,"hosting":true}', '')['verdict'], p.UNKNOWN)
        self.assertIsNone(p.parse_ipapi(b'{"status":"fail"}', ''))
        self.assertEqual(p.parse_proxycheck(b'{"status":"ok","192.0.2.1":{"proxy":"yes","type":"VPN"}}', '192.0.2.1')['verdict'], p.POSITIVE)
        self.assertEqual(p.parse_proxycheck(b'{"status":"ok","192.0.2.1":{"proxy":"no","type":"Hosting"}}', '192.0.2.1')['verdict'], p.UNKNOWN)
        self.assertEqual(p.parse_proxycheck(b'{"status":"ok","192.0.2.1":{"proxy":"no","type":"Residential"}}', '192.0.2.1')['verdict'], p.NEGATIVE)
        self.assertEqual(p.parse_ipquery(b'{"risk":{"is_vpn":false,"is_proxy":false,"is_tor":false,"is_datacenter":false}}', '')['verdict'], p.NEGATIVE)
        self.assertEqual(p.parse_iphub(b'{"block":2}', '')['verdict'], p.UNKNOWN)
        self.assertEqual(p.parse_iphub(b'{"block":1}', '')['verdict'], p.POSITIVE)
        # AdvancedAntiVPN's other services.
        self.assertEqual(p.parse_getipintel(b'{"status":"success","result":"0.995"}', '')['verdict'], p.POSITIVE)
        self.assertEqual(p.parse_getipintel(b'{"status":"success","result":"0.93"}', '')['verdict'], p.UNKNOWN)
        self.assertEqual(p.parse_getipintel(b'{"status":"success","result":"0.1"}', '')['verdict'], p.NEGATIVE)
        self.assertIsNone(p.parse_getipintel(b'{"status":"error","result":"-6"}', ''))
        with self.assertRaises(p.Limited):
            p.parse_getipintel(b'{"status":"error","result":"-5"}', '')
        self.assertEqual(p.parse_iphunter(b'{"status":"success","data":{"block":1}}', '')['verdict'], p.POSITIVE)
        self.assertEqual(p.parse_iphunter(b'{"status":"success","data":{"block":0}}', '')['verdict'], p.NEGATIVE)
        self.assertIsNone(p.parse_iphunter(b'{"status":"error","code":"Bad Ip Range"}', ''))
        self.assertEqual(p.parse_ipqs(b'{"success":true,"proxy":true,"vpn":true,"tor":false}', '')['verdict'], p.POSITIVE)
        self.assertEqual(p.parse_ipqs(b'{"success":true,"proxy":false,"vpn":false,"tor":false,"active_vpn":false,"active_tor":false}', '')['verdict'], p.NEGATIVE)
        with self.assertRaises(p.Limited):
            p.parse_ipqs(b'{"success":false,"message":"You have exceeded your request quota"}', '')
        # VPNDetection: free answers have no proxy or hosting flag; is_vpn and is_tor decide, a relay is no VPN.
        self.assertEqual(p.parse_vpndetection(b'{"ip":"192.0.2.1","is_vpn":true,"is_relay":false,"is_tor":false}', '')['verdict'], p.POSITIVE)
        self.assertEqual(p.parse_vpndetection(b'{"ip":"192.0.2.1","is_vpn":false,"is_relay":false,"is_tor":true}', '')['verdict'], p.POSITIVE)
        self.assertEqual(p.parse_vpndetection(b'{"ip":"192.0.2.1","is_vpn":false,"is_relay":false,"is_tor":false}', '')['verdict'], p.NEGATIVE)
        self.assertEqual(p.parse_vpndetection(b'{"ip":"192.0.2.1","is_vpn":false,"is_relay":true,"is_tor":false}', '')['verdict'], p.NEGATIVE)
        # Paid answers: a proxy kind is positive, hosting alone is review evidence.
        self.assertEqual(p.parse_vpndetection(b'{"is_vpn":false,"is_tor":false,"is_pubproxy":true,"is_dcproxy":false}', '')['verdict'], p.POSITIVE)
        self.assertEqual(p.parse_vpndetection(b'{"is_vpn":false,"is_tor":false,"is_hosting":true,"is_pubproxy":false}', '')['verdict'], p.UNKNOWN)
        self.assertIsNone(p.parse_vpndetection(b'{"error":"invalid api key"}', ''))
        vpndetection = next(x for x in p.SERVICES if x.id == 'vpndetection')
        self.assertEqual(vpndetection.url('203.0.113.9', 'k'), 'https://api.vpndetection.io/203.0.113.9')
        self.assertEqual(vpndetection.headers('k'), {'Authorization': 'Bearer k'})
        self.assertTrue(vpndetection.key_required)

    def test_interleaved_order_is_stable_and_keeps_cohort_shares(self):
        items = [dict(id=f'{c}-{i}', cohort=c) for c, n in (('a', 60), ('b', 30), ('c', 10)) for i in range(n)]
        first = self.p.order(items)
        self.assertEqual([i['id'] for i in first], [i['id'] for i in self.p.order(items)])
        head = [i['cohort'] for i in first[:20]]
        self.assertEqual((head.count('a'), head.count('b'), head.count('c')), (12, 6, 2))

    def test_daily_quota_leaves_the_rest_not_queried(self):
        p = self.p
        service = p.Service('t', 'T', lambda ip, k: f'https://example.invalid/{ip}', p.parse_letter('Y', 'N'), interval=0, daily=2)
        items = [dict(id=f's{i}', ip=f'192.0.2.{i}', cohort='x', label='vpn') for i in range(4)]
        out, _ = p.run_service(service, items, sleep=lambda s: None, fetch=lambda url, headers: (200, b'Y'))
        self.assertEqual([r.get('verdict', r.get('error')) for r in out], ['positive', 'positive', 'not_queried', 'not_queried'])

    def test_rate_limited_is_retried_once(self):
        p = self.p
        calls = []

        def fetch(url, headers):
            calls.append(url)
            if len(calls) == 1:
                raise urllib.error.HTTPError(url, 429, 'Too Many Requests', {}, None)
            return 200, b'N'
        service = p.Service('t', 'T', lambda ip, k: f'https://example.invalid/{ip}', p.parse_letter('Y', 'N'), interval=0)
        out, _ = p.run_service(service, [dict(id='s', ip='192.0.2.1', cohort='x', label='non_vpn')], sleep=lambda s: None, fetch=fetch)
        self.assertEqual((len(calls), out[0]['verdict']), (2, p.NEGATIVE))

    def test_chain_first_answer_decides_and_blackbox_needs_confirmation(self):
        p = self.p
        lists = p.Lists(dict(vpn='198.51.100.0/24\n', tor='', relay='', hosting='203.0.113.0/24\n'))
        items = [dict(id='home', ip='192.0.2.1', label='non_vpn', cohort='residential'),
                 dict(id='dc', ip='203.0.113.5', label='proxy', cohort='proxy'),
                 dict(id='vpn', ip='198.51.100.9', label='vpn', cohort='commercial_vpn')]
        answers = {('blackbox', 'home'): dict(verdict='positive'), ('blackbox', 'dc'): dict(verdict='positive'),
                   ('zowi', 'home'): dict(verdict='negative'), ('zowi', 'dc'): dict(verdict='negative'),
                   ('proxycheck', 'home'): dict(verdict='negative')}
        chain = ['intel', 'proxycheck', 'blackbox', 'zowi']
        plain = p.simulate(chain, answers, items, lists)
        self.assertEqual(plain, {'home': (False, 'proxycheck'), 'dc': (True, 'blackbox'), 'vpn': (True, 'intel')})
        used_up = p.simulate(chain, answers, items, lists, exhausted=('proxycheck',))
        self.assertEqual(used_up['home'], (True, 'blackbox'))
        confirmed = p.simulate(chain, answers, items, lists, confirm_blackbox=True, exhausted=('proxycheck',))
        # Outside Intel's hosting ranges an unconfirmed Blackbox listing passes on; inside, it still counts.
        self.assertEqual((confirmed['home'], confirmed['dc']), ((False, 'zowi'), (True, 'blackbox')))

    def test_public_answers_carry_no_addresses(self):
        p = self.p
        service = p.Service('t', 'T', lambda ip, k: f'https://example.invalid/{ip}', p.parse_letter('Y', 'N'), interval=0)
        out, raw = p.run_service(service, [dict(id='s', ip='192.0.2.77', cohort='x', label='vpn')], sleep=lambda s: None,
                                 fetch=lambda url, headers: (200, b'Y'))
        self.assertNotIn('192.0.2.77', json.dumps(out))


class Overview(unittest.TestCase):
    """bench.overview: draws from public results only, newest version per plugin, no addresses."""

    def test_run_step_forwards_its_env_into_the_container(self):
        # A variable set on the runner but missing from `docker run -e` never reaches the harness.
        import yaml
        path = os.path.join(os.path.dirname(__file__), '..', '.github', 'workflows', 'bench.yml')
        steps = yaml.safe_load(open(path))['jobs']['bench']['steps']
        run = next(s for s in steps if s.get('name') == 'Run')
        for name in run['env']:
            self.assertIn(f'-e {name}', run['run'], name)

    def test_nightly_products_are_released_and_pinned(self):
        # A misspelt or unreleased product in the nightly list would skip a plugin or put a candidate into the overview.
        import re
        import yaml
        from bench import products
        path = os.path.join(os.path.dirname(__file__), '..', '.github', 'workflows', 'bench.yml')
        script = yaml.safe_load(open(path))['jobs']['nightly']['steps'][1]['run']
        for variable in ('products', 'optimal_products'):
            names = re.search(rf'^\s*{variable}="([^"]+)"', script, re.M).group(1).split()
            for product_id in names:
                adapter = products.adapter(product_id)
                self.assertFalse(adapter.get('pre_release'), product_id)
                for pin_key in adapter['pins'].values():
                    self.assertIn(pin_key, products.pins(), product_id)
        labels = json.load(open(os.path.join(ROOT, 'docs', 'overview', 'labels.json')))
        shown = re.search(r'^\s*products="([^"]+)"', script, re.M).group(1).split()
        self.assertTrue([p for p in shown if p.startswith('connection-guard') and p in labels], shown)

    def test_keys_reach_only_the_providers_family(self):
        # Plugins never get an API key (METHODOLOGY 5); bench also drops them for every other family.
        import yaml
        path = os.path.join(os.path.dirname(__file__), '..', '.github', 'workflows', 'bench.yml')
        run = next(s for s in yaml.safe_load(open(path))['jobs']['bench']['steps'] if s.get('name') == 'Run')
        for name, value in run['env'].items():
            value = str(value)
            if 'secrets.' not in value or name.startswith('PLUGIN_KEY_'):
                continue  # licence keys a plugin cannot work without go to every run (checked below)
            # Every secret is tied to the providers family or to a keyed detection run of the optimal profile alone.
            self.assertIn("inputs.family == 'providers'", value, name)
            others = value.replace("inputs.family == 'providers'", '')
            if 'inputs.family ==' in others:
                self.assertIn("inputs.family == 'detection' && inputs.detection_profiles == 'optimal'", others, name)
                self.assertIn('inputs.use_keys', others, name)
        source = open(os.path.join(ROOT, 'harness', 'bench', '__main__.py')).read()
        self.assertIn('os.environ.pop(name, None)', source)
        from bench import engine, latest
        # Only declared licence keys are exempt, and only for plugins whose adapter names them.
        self.assertEqual(set(engine.LICENCE_KEYS), set(latest.LICENCE_KEYS))
        licence_env = {engine.KEYS[k][0] for k in engine.LICENCE_KEYS}
        self.assertEqual({n for n in run['env'] if n.startswith('PLUGIN_KEY_')}, licence_env)
        declared = {json.load(open(f)).get('licence_key', {}).get('env') for f in glob.glob(os.path.join(ROOT, 'products', '*.json'))
                    if isinstance(json.load(open(f)), dict) and json.load(open(f)).get('licence_key')}
        self.assertEqual(declared, licence_env)
        self.assertFalse(latest.keyed_run(dict(environment=dict(keys_present=dict(proxycheck=False, jarvis=True)))))

    def test_only_the_optimal_detection_run_keeps_keys(self):
        from bench.__main__ import keyed_run_allowed
        self.assertTrue(keyed_run_allowed('detection', 'optimal'))
        for family, profiles in (('detection', 'enforce'), ('detection', 'enforce,optimal'), ('performance', 'optimal'),
                                 ('functional', ''), ('all', 'optimal')):
            self.assertFalse(keyed_run_allowed(family, profiles), (family, profiles))

    def test_every_key_has_a_canary_and_its_own_hosts(self):
        from bench import engine
        canaries = engine.make_canaries(seed=1)
        spec = engine.secrets_spec(canaries)
        self.assertEqual(set(engine.KEYS), set(canaries))
        for name, entry in spec.items():
            if 'canary' in entry:
                self.assertTrue(entry['hosts'], name)
                self.assertRegex(entry['canary'], r'^[A-Za-z0-9-]+$')

    def test_overview_accent_follows_the_shown_value(self):
        from bench import overview
        self.assertEqual(overview.fmt_ms(2.04), '2.0 ms')
        self.assertEqual(overview.fmt_ms(1.6), '1.6 ms')
        self.assertEqual(overview.fmt_ms(287.0), '287 ms')
        self.assertEqual(overview.best({'a': 2.0, 'b': 1.6, 'c': 1.62}, True, overview.fmt_ms), {'b', 'c'})
        self.assertEqual(overview.best({'a': 2.0, 'b': 1.6}, True, overview.fmt_ms), {'b'})

    def test_overview_from_minimal_results(self):
        from bench import overview
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, 'detection'))
            os.makedirs(os.path.join(tmp, 'failure'))
            rows = []
            for i, (cohort, label) in enumerate([('commercial_vpn', 'vpn'), ('residential', 'non_vpn')]):
                rows.append(dict(subject=f'{cohort}-{i}', cohort=cohort, label=label, attempt=0, products={
                    p: dict(blocked=label == 'vpn', outcome='DENY_LOGIN' if label == 'vpn' else 'ALLOW', decision_ms=10)
                    for p in ('connection-guard', 'connection-guard-candidate', 'foxgate')}))
            json.dump(dict(profile='enforce', platform='velocity', rows=rows), open(os.path.join(tmp, 'detection', 'enforce.json'), 'w'))
            json.dump(dict(product='foxgate', fault='timeout', during=dict(vpn=dict(blocked=True), tor=dict(blocked=True),
                           residential=dict(blocked=False, decision_ms=12000))), open(os.path.join(tmp, 'failure', 'foxgate-timeout.json'), 'w'))
            json.dump(dict(run_id='1-detection', environment=dict(started='2026-10-06T22:25:25+00:00')), open(os.path.join(tmp, 'manifest.json'), 'w'))
            page, height = overview.build([tmp])
            self.assertIn('Detection and false positives', page)
            self.assertIn('When detection services fail', page)
            self.assertIn('FoxGate', page)
            self.assertGreater(height, 600)
            # Only the newest Connection Guard is drawn.
            self.assertEqual(overview.newest_only(['connection-guard-candidate', 'connection-guard', 'foxgate']),
                             ['connection-guard-candidate', 'foxgate'])
            self.assertIsNone(__import__('re').search(r'\b\d{1,3}(\.\d{1,3}){3}\b', page.split('</style>', 1)[1]))

    def test_own_service_is_shown_apart_and_not_ranked(self):
        # Connection Guard Intel's lists label the dataset: its row shows coverage, so it takes no score, no accent and
        # no place in the order of the other services.
        from bench import overview
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, 'providers'))
            entry = lambda name, caught, **extra: dict(dict(name=name, caught=caught, bad=10, refused=0, good=5, subjects=15, answered=15,
                                                            ms_p50=80, keyed=False, errors={}), **extra)
            services = {'cg-intel': entry('Connection Guard Intel', 10, own=True, local=True, ms_p50=0.05),
                        'zowi': entry('zowi', 9), 'ipquery': entry('IPQuery', 7)}
            json.dump(dict(meta=dict(started='2026-12-06T07:20:55+00:00', subjects=15), services=services, chains=[]),
                      open(os.path.join(tmp, 'providers', 'summary.json'), 'w'))
            json.dump(dict(run_id='1-providers', environment=dict(started='2026-12-06T07:20:55+00:00')), open(os.path.join(tmp, 'manifest.json'), 'w'))
            saved = os.environ.get('BENCH_FRESHNESS')
            os.environ['BENCH_FRESHNESS'] = 'off'
            try:
                md = overview.markdown(overview.build([tmp])[0])
            finally:
                if saved is None:
                    os.environ.pop('BENCH_FRESHNESS')
                else:
                    os.environ['BENCH_FRESHNESS'] = saved
        rows = [line for line in md.splitlines() if line.startswith('| ')]
        names = [line.split('|')[1].strip() for line in rows]
        # Below the ranked services, under its own heading.
        order = ['zowi', 'IPQuery', "***Not ranked · the benchmark author's own service***", 'Connection Guard Intel (see note)']
        self.assertEqual([n for n in names if n in order], order)
        intel = next(line for line in rows if line.startswith('| Connection Guard Intel'))
        self.assertIn('| not ranked |', intel)
        self.assertNotIn('**', intel)
        zowi = next(line for line in rows if line.startswith('| zowi'))
        self.assertIn('**9/10**', zowi)

    def test_version_order(self):
        from bench import overview
        self.assertLess(overview.version_key('1.2.0-pre10'), overview.version_key('1.2.0'))
        self.assertLess(overview.version_key('0.5.1'), overview.version_key('0.6.0'))


class ProviderQuota(unittest.TestCase):
    def test_three_limits_in_a_row_end_the_day(self):
        from bench import providers as p
        calls = []

        def fetch(url, headers):
            calls.append(url)
            raise urllib.error.HTTPError(url, 429, 'Too Many Requests', {}, None)
        service = p.Service('t', 'T', lambda ip, k: f'https://example.invalid/{ip}', p.parse_letter('Y', 'N'), interval=0)
        items = [dict(id=f's{i}', ip=f'192.0.2.{i}', cohort='x', label='vpn') for i in range(10)]
        out, _ = p.run_service(service, items, sleep=lambda s: None, fetch=fetch)
        self.assertEqual(len(calls), 6)  # three subjects, each asked twice
        self.assertTrue(all(r['error'] == 'rate_limited' for r in out))

    def test_proxycheck_limit_message_is_a_rate_limit(self):
        from bench import providers as p
        service = p.BY_ID['proxycheck']
        rec, _ = p.query(service, dict(id='s', ip='192.0.2.1', cohort='x', label='vpn'), '',
                         fetch=lambda url, headers: (200, b'{"status":"denied","message":"1,000 free queries exhausted. Daily limit reached."}'))
        self.assertEqual(rec['error'], 'rate_limited')


class UnlistedLookups(unittest.TestCase):
    def test_lookup_to_an_unlisted_host_is_caught(self):
        from bench import heavy
        events = [dict(host='api.zowi.gay', subject_ip='198.51.100.7'), dict(host='blackbox.ipinfo.app', subject_ip='198.51.100.7'),
                  dict(host='central.zowi.gay', subject_ip=None)]
        self.assertEqual(heavy.unlisted_lookups(events, ['blackbox.ipinfo.app', 'central.zowi.gay'], {'198.51.100.7'}), {'api.zowi.gay': 1})

    def test_adapters_list_their_own_lookup_services(self):
        # Hosts each product is known to ask about a player's address (from published egress logs).
        known = {'foxgate': ['api.zowi.gay', 'blackbox.ipinfo.app', 'ip-api.com'],
                 'connection-guard-candidate': ['api.zowi.gay', 'blackbox.ipinfo.app', 'api.ipquery.io', 'proxycheck.io']}
        for product, hosts in known.items():
            adapter = json.load(open(os.path.join(ROOT, 'products', product + '.json')))
            for host in hosts:
                self.assertIn(host, adapter['lookup_hosts'], f'{product}: {host}')


class RelayInChains(unittest.TestCase):
    def test_relay_hit_lets_the_player_in_before_any_service(self):
        from bench import providers as p
        lists = p.Lists(dict(vpn='', tor='', relay='104.28.0.0/16\n', hosting=''))
        items = [dict(id='warp', ip='104.28.200.15', label='non_vpn', cohort='residential')]
        answers = {('blackbox', 'warp'): dict(verdict='positive')}
        self.assertEqual(p.simulate(['intel', 'blackbox'], answers, items, lists), {'warp': (False, 'intel-relay')})


class IntelProxyStep(unittest.TestCase):
    def test_proxy_list_counts_only_in_the_061_step(self):
        from bench import providers as p
        lists = p.Lists(dict(vpn='', tor='', relay='', hosting='', proxy='45.90.28.7\n'))
        items = [dict(id='px', ip='45.90.28.7', label='proxy', cohort='proxy')]
        self.assertEqual(p.simulate(['intel'], {}, items, lists), {'px': (False, None)})
        self.assertEqual(p.simulate(['intel', 'intel-proxy'], {}, items, lists), {'px': (True, 'intel-proxy')})


class IntelAsService(unittest.TestCase):
    def test_intel_reads_like_a_service(self):
        from bench import providers as p
        lists = p.Lists(dict(vpn='45.90.28.0/24\n', tor='', relay='104.28.0.0/16\n', hosting='45.90.29.0/24\n', proxy='45.90.30.7\n'))
        items = [dict(id=i, ip=ip, label='x', cohort='x') for i, ip in
                 (('vpn', '45.90.28.7'), ('proxy', '45.90.30.7'), ('relay', '104.28.200.15'), ('dc', '45.90.29.1'), ('none', '8.8.4.4'))]
        got = {r['id']: r['verdict'] for r in p.intel_answers(lists, items)}
        self.assertEqual(got, dict(vpn='positive', proxy='positive', relay='negative', dc='unknown', none='unknown'))
        summary = p.summarize(p.intel_answers(lists, items), items)
        self.assertTrue(summary['cg-intel']['own'] and summary['cg-intel']['local'])


class BoughtProducts(unittest.TestCase):
    """A paid JAR's buyer id must never reach a public result (bench/private.py)."""

    def setUp(self):
        from bench import private
        self.private = private
        self.directory = tempfile.mkdtemp()
        self.saved = private.DIRECTORY
        private.DIRECTORY = self.directory
        self.jar = b'PK fake jar 7771234'
        with open(os.path.join(self.directory, 'AdvancedAntiVPN-2.31.8.jar'), 'wb') as handle:
            handle.write(self.jar)
        with open(os.path.join(self.directory, 'private.json'), 'w') as handle:
            json.dump(dict(sha256={'AdvancedAntiVPN-2.31.8.jar': hashlib.sha256(self.jar).hexdigest()},
                           redact=['7771234', '55501']), handle)

    def tearDown(self):
        self.private.DIRECTORY = self.saved

    def test_public_repository_holds_no_hash_or_id(self):
        for pin in self.private.pins().values():
            self.assertTrue(pin['private'])
            self.assertFalse({'sha256', 'sha512', 'url', 'redact'} & set(pin))

    def test_jar_is_verified_against_the_private_hash(self):
        self.assertTrue(self.private.jar('advancedantivpn-2.31.8').endswith('AdvancedAntiVPN-2.31.8.jar'))
        with open(os.path.join(self.directory, 'AdvancedAntiVPN-2.31.8.jar'), 'ab') as handle:
            handle.write(b'x')
        with self.assertRaises(RuntimeError):
            self.private.jar('advancedantivpn-2.31.8')

    def test_buyer_id_is_masked_and_a_leak_is_found(self):
        line = 'Plugin registered to 7771234 | 55501 GET /legacy/premium.php?user_id=7771234'
        self.assertNotIn('7771234', self.private.redact(line))
        self.assertNotIn('55501', self.private.redact(line))
        self.assertEqual(self.private.redact('"served_ms": 77712345, "port": 555012'), '"served_ms": 77712345, "port": 555012')
        results = tempfile.mkdtemp()
        with open(os.path.join(results, 'clean.log'), 'w') as handle:
            handle.write(self.private.redact(line))
        self.assertEqual(self.private.leaks(results), [])
        with open(os.path.join(results, 'leak.log'), 'w') as handle:
            handle.write(line)
        self.assertEqual(self.private.leaks(results), ['leak.log'])

    def test_egress_log_masks_the_buyer_id(self):
        spec = engine.secrets_spec(dict(proxycheck='1-2-3-4', vpnapi='ab'))
        box = interposer.Interposer(tempfile.mkdtemp(), interposer.secrets_from_environment(spec))
        self.assertNotIn('7771234', box.redact('/legacy/premium.php?user_id=7771234&resource_id=101081'))


class PinnedVersionsAreNotAddresses(unittest.TestCase):
    def test_four_part_version_survives_masking(self):
        from bench.__main__ import _mask
        self.assertEqual(_mask('1.10.1.1', '<ip>'), '1.10.1.1')
        self.assertEqual(_mask('8.8.4.4', '<ip>'), '<ip>')

    def test_every_adapter_has_an_upgrade_marker_when_it_pins_a_previous_release(self):
        from bench import scenarios
        for name in os.listdir(os.path.join(ROOT, 'products')):
            if name.endswith('-pins.json') or not name.endswith('.json'):
                continue
            adapter = json.load(open(os.path.join(ROOT, 'products', name)))
            if adapter.get('previous_pins'):
                self.assertIn(adapter['id'], scenarios.UPGRADE_MARKERS, name)


class PlayerAccounts(unittest.TestCase):
    def test_name_lookup_answers_like_a_real_account(self):
        box = interposer.Interposer(tempfile.mkdtemp())
        box.configure(engine.measurement_rules())
        self.assertEqual(box.rule_for('api.mojang.com', '/users/profiles/minecraft/kauriv000019')['action'], 'mojang-profile')
        self.assertNotEqual(box.rule_for('api.mojang.com', '/other')['action'], 'mojang-profile')
        answer = json.loads(interposer.Interposer.mojang_profile('/users/profiles/minecraft/kauriv000019')['body'])
        self.assertEqual(answer['name'], 'kauriv000019')
        self.assertEqual(len(answer['id']), 32)
        self.assertEqual(answer['id'][12], '3')  # name-based (offline-mode) UUID


class MeasuredDates(unittest.TestCase):
    def test_span_of_the_runs_shown(self):
        from bench import overview
        m = lambda s, d=0: dict(environment=dict(started=s), duration_s=d)
        self.assertEqual(overview.measured_dates([m('2026-10-06T22:25:11+00:00', 3000), m('2026-10-07T08:26:33+00:00')]),
                         '6–7 October 2026')
        self.assertEqual(overview.measured_dates([m('2026-10-07T08:00:00+00:00', 60)]), '7 October 2026')


class ReadmeOverviewSelection(unittest.TestCase):
    """A newer run with only some products adds them; the other products keep their newest result."""

    def run_folder(self, base, run_id, products, detection_profile=None):
        folder = os.path.join(base, str(run_id))
        os.makedirs(os.path.join(folder, 'platform'))
        keys = dict(proxycheck=detection_profile == 'proxycheck_key', vpnapi=False)
        json.dump(dict(products=products, environment=dict(started='2026-10-07T08:00:00+00:00', keys_present=keys)),
                  open(os.path.join(folder, 'manifest.json'), 'w'))
        for p in products:
            json.dump(dict(product=p, platform='paper', result=[]), open(os.path.join(folder, 'platform', f'{p}-paper.json'), 'w'))
        if detection_profile:
            os.makedirs(os.path.join(folder, 'detection'))
            rows = [dict(subject=f's{i}', cohort='tor', label='vpn', attempt=0,
                         products={p: dict(blocked=True) for p in products}) for i in range(3)]
            json.dump(dict(profile=detection_profile, chunk=None, rows=rows),
                      open(os.path.join(folder, 'detection', f'{detection_profile}.json'), 'w'))

    def test_partial_run_adds_products(self):
        from bench import latest
        base = tempfile.mkdtemp()
        self.run_folder(base, 2, ['kaurivpn'], 'enforce')
        self.run_folder(base, 1, ['connection-guard', 'foxgate'], 'enforce')
        saved = latest.runs, latest.dataset.public_items
        latest.runs = lambda repo, limit: [dict(id=2), dict(id=1)]
        latest.dataset.public_items = lambda version: [{}] * 3
        try:
            chosen, providers, profile = latest.select('x', base)
        finally:
            latest.runs, latest.dataset.public_items = saved
        self.assertEqual(sorted(chosen['functional']), ['connection-guard', 'foxgate', 'kaurivpn'])
        self.assertEqual(sorted(chosen['detection']), ['connection-guard', 'foxgate', 'kaurivpn'])
        self.assertEqual(profile, 'enforce')

    def test_each_family_shows_the_newest_version_it_has(self):
        from bench import latest
        base = tempfile.mkdtemp()
        self.run_folder(base, 3, ['connection-guard-062'], None)  # only a functional run of the new release so far
        self.run_folder(base, 1, ['connection-guard-061', 'foxgate'], 'enforce')
        saved = latest.runs, latest.dataset.public_items, latest.withheld
        latest.runs = lambda repo, limit: [dict(id=3), dict(id=1)]
        latest.dataset.public_items = lambda version: [{}] * 3
        latest.withheld = lambda product: False
        try:
            chosen, _, _ = latest.select('x', base)
        finally:
            latest.runs, latest.dataset.public_items, latest.withheld = saved
        self.assertEqual(sorted(chosen['functional']), ['connection-guard-062', 'foxgate'])
        self.assertEqual(sorted(chosen['detection']), ['connection-guard-061', 'foxgate'])

    def test_overview_draws_each_family_with_its_newest_version(self):
        from bench import overview
        self.assertEqual(overview.newest_of({'connection-guard-061': 1, 'connection-guard-062': 2, 'none': 3}),
                         {'connection-guard-062': 2, 'none': 3})

    def test_previous_overview_runs_back_a_family_outside_the_window(self):
        from bench import latest
        base = tempfile.mkdtemp()
        self.run_folder(base, 5, ['connection-guard'], 'enforce')
        self.run_folder(base, 1, ['connection-guard', 'foxgate'], None)  # an old functional run, outside the window
        os.makedirs(os.path.join(base, '9'))  # used before, artifact expired: an empty folder
        saved = latest.runs, latest.gh, latest.dataset.public_items
        latest.runs = lambda repo, limit: [dict(id=5, created_at='2026-11-22T01:00:00Z')]
        asked = []
        def gh(*args):
            asked.append(args[1])
            return json.dumps(dict(id=int(args[1].rsplit('/', 1)[1]), created_at='2026-10-20T01:00:00Z'))
        latest.gh = gh
        latest.dataset.public_items = lambda version: [{}] * 3
        dates = {}
        try:
            chosen, _, _ = latest.select('x', base, previous=dict(runs=dict(functional=['1', '5'], redis=['9'])), dates=dates)
        finally:
            latest.runs, latest.gh, latest.dataset.public_items = saved
        self.assertEqual(asked, ['repos/x/actions/runs/9', 'repos/x/actions/runs/1'])  # not 5: in the window
        self.assertEqual(chosen['functional']['connection-guard'][0][0], '5')  # the newer run wins
        self.assertEqual(chosen['functional']['foxgate'][0][0], '1')  # kept from the previous overview
        self.assertEqual(dates['1'], '2026-10-20')

    def test_stale_families_are_named(self):
        import datetime
        from bench import latest
        runs_used = dict(detection=['5'], performance=['1'], functional=['5'])
        dates = {'5': '2026-11-22', '1': '2026-10-01'}
        out = latest.stale(runs_used, dates, today=datetime.date(2026, 11, 22))
        self.assertIn('older than 30 days', out['performance'])
        self.assertEqual(out['redis'], 'no result in the overview')
        self.assertNotIn('functional', out)
        self.assertNotIn('detection', out)

    def test_runs_with_a_key_never_show_plugins(self):
        from bench import latest
        self.assertTrue(latest.keyed_run(dict(environment=dict(keys_present=dict(proxycheck=True, vpnapi=False)))))
        self.assertTrue(latest.keyed_run(dict(environment={})))  # does not say: not shown
        self.assertFalse(latest.keyed_run(dict(environment=dict(keys_present=dict(proxycheck=False, vpnapi=False)))))
        self.assertFalse(latest.keyed_run(dict(family='providers', environment={})))

    def test_keyed_runs_are_skipped_for_plugins(self):
        from bench import latest
        base = tempfile.mkdtemp()
        self.run_folder(base, 3, ['connection-guard', 'foxgate'], 'proxycheck_key')
        self.run_folder(base, 2, ['kaurivpn'], 'enforce')
        self.run_folder(base, 1, ['connection-guard', 'foxgate'], 'enforce')
        saved = latest.runs, latest.dataset.public_items
        latest.runs = lambda repo, limit: [dict(id=3), dict(id=2), dict(id=1)]
        latest.dataset.public_items = lambda version: [{}] * 3
        try:
            chosen, _, profile = latest.select('x', base)
        finally:
            latest.runs, latest.dataset.public_items = saved
        self.assertEqual(profile, 'enforce')
        self.assertEqual(chosen['detection']['connection-guard'][0][0], '1')
        self.assertEqual(chosen['functional']['connection-guard'][0][0], '1')


class CapacityRamp(unittest.TestCase):
    """A ramp step works only when nearly every join was decided and checked, fast enough to wait for."""

    def step(self, outcomes, checked, p95, n=1000):
        return dict(distinct_subjects=n, outcomes=outcomes, subjects_checked=checked, decision_ms=dict(p95=p95))

    def test_a_clean_step_works(self):
        from bench import heavy
        self.assertEqual(heavy.ramp_failures(self.step({'ALLOW': 995, 'DENY_LOGIN': 5}, 1000, 400), 'connection-guard-061'), [])

    def test_unchecked_players_break_a_plugin_but_not_the_baseline(self):
        from bench import heavy
        step = self.step({'ALLOW': 1000}, 500, 400)
        self.assertIn('500 of 1000 players got in unchecked', heavy.ramp_failures(step, 'foxgate-pre12'))
        self.assertEqual(heavy.ramp_failures(step, 'none'), [])

    def test_a_ramp_with_an_unanswered_service_is_not_shown(self):
        import tempfile
        from bench import latest, overview
        with tempfile.TemporaryDirectory() as folder:
            os.makedirs(os.path.join(folder, 'performance'))
            clean = dict(steps=[dict(rate=25, failures=[], template_misses={})], capacity_per_s=25)
            missed = dict(steps=[dict(rate=25, failures=['x'], template_misses={'marvinmc.dev': 161})], capacity_per_s=None)
            for name, ramp in (('a', clean), ('b', missed)):
                json.dump(dict(product=name, ramp=ramp), open(os.path.join(folder, 'performance', name + '.json'), 'w'))
            self.assertEqual(sorted(latest.product_files(folder, 'ramp')), ['a'])
            self.assertEqual(sorted(overview.ramps([folder])), ['a'])

    def test_the_stress_test_names_the_load_profile_it_ran_with(self):
        import tempfile
        from bench import overview, products
        self.assertEqual(products.adapter('proxyshield-310').get('load_profile'), 'no_fast_admit')
        with tempfile.TemporaryDirectory() as folder:
            os.makedirs(os.path.join(folder, 'performance'))
            burst = dict(decision_ms=dict(p95=900), subjects_checked=1000, distinct_subjects=1000)
            for index, (product, profile) in enumerate((('proxyshield-310', 'no_fast_admit'), ('proxyshield-310', 'no_fast_admit'),
                                                        ('kaurivpn', 'enforce'), ('kaurivpn', 'no_fast_admit'))):
                json.dump(dict(product=product, profile=profile, round=index, burst=burst),
                          open(os.path.join(folder, 'performance', f'{index}.json'), 'w'))
            perf = overview.performance([folder])['velocity']
            self.assertEqual(perf['proxyshield-310']['profile'], 'no_fast_admit')
            self.assertIsNone(perf['kaurivpn']['profile'])  # mixed rounds name no profile

    def test_a_ramp_only_run_does_not_replace_the_stress_test(self):
        import tempfile
        from bench import latest
        with tempfile.TemporaryDirectory() as folder:
            os.makedirs(os.path.join(folder, 'performance'))
            for name, record in (('a', dict(product='a', burst={})), ('b', dict(product='b', ramp={})),
                                 ('c', dict(product='c', harness_error='x'))):
                json.dump(record, open(os.path.join(folder, 'performance', name + '.json'), 'w'))
            self.assertEqual(sorted(latest.product_files(folder, 'performance')), ['a', 'c'])

    def test_the_results_page_shows_the_numbers_of_the_graphic(self):
        from bench import overview
        bars, _ = overview.bar_card('Wave', 'Higher is better.', [('a', 'Plugin A', 10, '10 of 10', 'fast', False),
                                                                ('b', 'Plugin B', 4, '4 of 10', '6 unchecked', False)], low=False)
        table, _ = overview.table_card('Faults', 'Still refused.', ['', 'Plugin A 1.0', 'Plugin B'],
                                       [('', [overview.td('Timeout'), overview.td(overview.MARK[True]), overview.td(overview.MARK[False])]),
                                        ('groupr', ['<td class="group" colspan="3">Rates</td>']),
                                        ('', [overview.td('Caught<span class="frac">5</span>'), overview.td('5', 'best'), overview.td('3')])])
        page = f'<html><body><header><h1>Title</h1></header>{bars}{table}<footer><span>runs 1<br>Bold note.</span></footer></body></html>'
        md = overview.markdown(page)
        self.assertIn('| Plugin A | **10 of 10** | fast |', md)
        self.assertIn('| Plugin B | 4 of 10 | 6 unchecked |', md)
        self.assertIn('|   | Plugin A 1.0 | Plugin B |', md)
        self.assertIn('| Timeout | ✅ | ❌ |', md)
        self.assertIn('| ***Rates*** | | |', md)
        self.assertIn('| Caught (5) | **5** | 3 |', md)
        self.assertIn('runs 1  \nBold note.  ', md)

    def test_a_lookup_after_the_decision_does_not_check_the_player(self):
        from bench import heavy
        results = [dict(subject_ip='a', outcome='ALLOW', started_at=100.0, marks=dict(login_success=500.0)),
                   dict(subject_ip='b', outcome='ALLOW', started_at=100.0, marks=dict(login_success=10000.0)),
                   dict(subject_ip='c', outcome='ALLOW', marks=dict(login_success=10.0))]  # before 25 Nov: no wall clock
        calls = [dict(host='s', subject_ip='a', ts=100.4),   # answered before the decision
                 dict(host='s', subject_ip='b', ts=125.0),   # asked long after the player was let in (queue backlog)
                 dict(host='s', subject_ip='c', ts=999.0)]
        self.assertEqual(heavy.timely(calls, results), {'a', 'c'})
        self.assertEqual(heavy.timely(calls, results, after_join=True), {'a', 'b', 'c'})  # checks after the join by design
        step = heavy.summarize(results, calls, ['s'], [dict(ip='a'), dict(ip='b'), dict(ip='c')])
        self.assertEqual((step['subjects_checked'], step['late_lookups']), (2, 1))

    def test_no_ramp_step_goes_above_what_the_harness_sends_without_a_plugin(self):
        from bench import heavy
        self.assertEqual(heavy.ramp_rates([25, 50, 100, 200, 400], 131), [25, 50, 100, 131])
        self.assertEqual(heavy.ramp_rates([25, 50], None), [25, 50])
        step = lambda rate, bad=False, limited=False: dict(rate=rate, failures=['x'] if bad else [], harness_limited=limited)
        # A slow sender below the ceiling no longer ends the search: 37 worked, 50 did not, so halve on.
        self.assertEqual(heavy.ramp_next([25, 50, 100], [step(25), step(50, bad=True), step(37)], 5), 43)
        self.assertIsNone(heavy.ramp_next([25, 50, 100, 131], [step(r) for r in (25, 50, 100)] + [step(131, limited=True)], 5))

    def test_ramp_halves_between_the_last_good_and_the_first_bad_rate(self):
        from bench import heavy
        rates = [25, 50, 100, 200]
        step = lambda rate, bad=False, limited=False: dict(rate=rate, failures=['x'] if bad else [], harness_limited=limited)
        self.assertEqual(heavy.ramp_next(rates, [], 5), 25)
        self.assertEqual(heavy.ramp_next(rates, [step(25), step(50)], 5), 100)
        done = [step(25), step(50), step(100, bad=True)]
        self.assertEqual(heavy.ramp_next(rates, done, 5), 75)
        done += [step(75)]
        self.assertEqual(heavy.ramp_next(rates, done, 5), 87)
        done += [step(87, bad=True), step(81), step(84, bad=True)]
        self.assertIsNone(heavy.ramp_next(rates, done, 5))  # 81 works, 84 does not: within 5 a second
        self.assertIsNone(heavy.ramp_next(rates, [step(25), step(50, limited=True)], 5))  # the harness, not the plugin
        self.assertIsNone(heavy.ramp_next(rates, [step(r) for r in rates], 5))  # never broke

    def test_timeouts_and_slow_decisions_break_a_step(self):
        from bench import heavy
        failures = heavy.ramp_failures(self.step({'ALLOW': 970, 'TIMEOUT': 30}, 1000, 6000), 'none')
        self.assertTrue(any('30 of 1000 joins got no decision' in f for f in failures))
        self.assertTrue(any('p95 6000 ms' in f for f in failures))


class WaveChecked(unittest.TestCase):
    """A wave player counts as checked when a service was asked about them or the plugin refused them."""

    def test_refused_from_own_list_counts_as_checked(self):
        from bench import heavy
        subjects = [dict(ip=f'192.0.2.{i}') for i in range(1, 5)]
        results = [dict(subject_ip='192.0.2.1', outcome='ALLOW'), dict(subject_ip='192.0.2.2', outcome='DENY_LOGIN'),
                   dict(subject_ip='192.0.2.3', outcome='ALLOW'), dict(subject_ip='192.0.2.4', outcome='CLOSED')]
        events = [dict(host='api.example', subject_ip='192.0.2.1'), dict(host='api.example', subject_ip='192.0.2.4')]
        out = heavy.summarize(results, events, ['api.example'], subjects)
        self.assertEqual(out['subjects_with_lookup'], 2)
        self.assertEqual(out['subjects_checked'], 3)  # .1 looked up, .2 refused from a list, .4 looked up; .3 unchecked


class OptimalTable(unittest.TestCase):
    """The best-configuration table takes the optimal profile from keyed runs only; the standard table never does."""

    def run_folder(self, base, run_id, products, profile, keyed):
        folder = os.path.join(base, str(run_id))
        os.makedirs(os.path.join(folder, 'detection'))
        json.dump(dict(products=products, environment=dict(started='2026-10-13T08:00:00+00:00',
                                                           keys_present=dict(proxycheck=keyed, vpnapi=keyed))),
                  open(os.path.join(folder, 'manifest.json'), 'w'))
        rows = [dict(subject=f's{i}', cohort='tor', label='tor', attempt=0, products={p: dict(blocked=True) for p in products})
                for i in range(3)]
        json.dump(dict(profile=profile, chunk=None, rows=rows), open(os.path.join(folder, 'detection', f'{profile}.json'), 'w'))

    def select(self, shown):
        from bench import latest
        base = tempfile.mkdtemp()
        self.run_folder(base, 4, ['foxgate', 'kaurivpn'], 'optimal', False)  # optimal without keys: ignored
        self.run_folder(base, 3, ['foxgate', 'kaurivpn'], 'enforce', True)   # standard pass with keys: ignored
        self.run_folder(base, 2, ['foxgate', 'kaurivpn'], 'optimal', True)
        self.run_folder(base, 1, ['foxgate', 'kaurivpn'], 'enforce', False)
        saved = latest.runs, latest.dataset.public_items, latest.OPTIMAL_SHOWN
        latest.runs = lambda repo, limit: [dict(id=4), dict(id=3), dict(id=2), dict(id=1)]
        latest.dataset.public_items = lambda version: [{}] * 3
        latest.OPTIMAL_SHOWN = shown
        try:
            chosen, _, profile = latest.select('x', base)
        finally:
            latest.runs, latest.dataset.public_items, latest.OPTIMAL_SHOWN = saved
        self.assertEqual({p: s[0][0] for p, s in chosen['detection'].items()}, {'foxgate': '1', 'kaurivpn': '1'})
        return chosen

    def test_optimal_only_from_keyed_runs(self):
        chosen = self.select(True)
        self.assertEqual({p: s[0][0] for p, s in chosen['detection-optimal'].items()}, {'foxgate': '2', 'kaurivpn': '2'})

    def test_optimal_series_paused(self):
        from bench import latest
        self.assertFalse(latest.OPTIMAL_SHOWN)  # paused on 28 Nov 2026 (owner decision)
        self.assertEqual(self.select(False)['detection-optimal'], {})


class ProviderScore(unittest.TestCase):
    def test_score_weights_refusals_three_times_and_speed_only_a_little(self):
        from bench import providers as p
        s = dict(caught=379, bad=382, refused=12, good=310, ms_p50=69.0, caught_ci=[0.977, 0.997], refused_ci=[0.022, 0.067])
        self.assertEqual(p.score(s), 87.3)
        local = dict(caught=289, bad=382, refused=0, good=310, ms_p50=0.0, caught_ci=[0.71, 0.80], refused_ci=[0.0, 0.012])
        self.assertEqual(p.score(local), 75.7)
        low, high = p.score_range(s)
        self.assertLess(low, p.score(s))
        self.assertGreater(high, p.score(s))
        self.assertEqual(p.score(dict(caught=0, bad=382, refused=0, good=310, ms_p50=612.0)), 0.0)


class OverviewJobNeedsNoPackages(unittest.TestCase):
    """.github/workflows/overview.yml runs bench.latest with bare Python: no yaml, cryptography or h2."""

    def test_latest_and_score_import_without_packages(self):
        import subprocess, sys
        code = ('import builtins, sys\n'
                'real = builtins.__import__\n'
                'def guard(name, *a, **k):\n'
                '    if name.split(".")[0] in ("yaml", "cryptography", "h2"): raise ImportError(name)\n'
                '    return real(name, *a, **k)\n'
                'builtins.__import__ = guard\n'
                'from bench import latest, overview, score\n'
                's = dict(caught=1, bad=2, refused=0, good=2, ms_p50=0)\n'
                'assert score.score(s) == 50.0\n')
        env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, 'harness'))
        result = subprocess.run([sys.executable, '-c', code], env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)


class MoreOperators(unittest.TestCase):
    """The 20 operator sources added on 28 Nov 2026, fed from canned answers instead of the network."""

    class Src:
        def __init__(self, answers, dns, broken=()):
            self.answers, self.dns, self.broken, self.records = answers, dns, set(broken), {}

        def json(self, name, url, public=True):
            if name in self.broken:
                raise ValueError('broken answer')
            return self.answers.get(name, {'servers': [], 'data': [], 'datacenters': [], 'locations': []} if name != 'nym' else [])

        def get(self, name, url, public=True):
            if name == 'privadovpn':
                buf = io.BytesIO()
                with zipfile.ZipFile(buf, 'w') as z:
                    z.writestr('a.ovpn', 'client\nremote nl1.privado.example 1194\nremote 185.65.134.70 1194\n')
                return buf.getvalue()
            return b''

        def resolved(self, name, hostnames):
            self.records[name] = {}
            return {h: self.dns.get(h, []) for h in hostnames}

    def test_operators_and_failures(self):
        from bench import dataset
        answers = {
            'airvpn': {'servers': [{'health': 'ok', 'country_code': 'ch', 'ip_v4_in1': '185.65.134.66', 'ip_v6_in1': '2a03:1b20:4:f011::a01f'},
                                   {'health': 'error', 'ip_v4_in1': '185.65.134.99'}]},
            'nym': [{'ip_addresses': ['89.36.162.71'], 'location': {'asn': {'kind': 'other'}},
                     'last_probe': {'outcome': {'as_exit': {'can_route_ip_external_v4': True}}}},
                    {'ip_addresses': ['89.36.162.72'], 'location': {'asn': {'kind': 'residential'}},
                     'last_probe': {'outcome': {'as_exit': {'can_route_ip_external_v4': True}}}}],
            'gluetun-expressvpn': {'servers': [{'hostname': 'albania.example', 'country': 'Albania', 'ips': ['31.171.152.205']}]},
        }
        src = self.Src(answers, {'albania.example': ['31.171.154.187'], 'nl1.privado.example': ['91.148.224.10']}, broken={'windscribe'})
        v4, v6 = {}, {}
        unavailable = dataset.more_operators(src, v4, v6)
        ips = lambda d, p: sorted(c['ip'] for c in d.get(p, []))
        self.assertEqual(ips(v4, 'airvpn'), ['185.65.134.66'])
        self.assertEqual(ips(v6, 'airvpn'), ['2a03:1b20:4:f011::a01f'])
        self.assertEqual(ips(v4, 'nym'), ['89.36.162.71'])  # the gateway in a home network is left out
        self.assertEqual(ips(v4, 'expressvpn'), ['31.171.154.187'])  # resolved now, not gluetun's recorded address
        self.assertEqual(ips(v4, 'privadovpn'), ['185.65.134.70', '91.148.224.10'])
        self.assertIn('windscribe', unavailable)
        self.assertNotIn('windscribe', v4)


class BrokenArchiveAnswers(unittest.TestCase):
    """The RIPE Atlas archive sometimes arrives broken (15 and 27 Dec 2026): fetched again, never cached."""
    URL = 'https://atlas.example/archive/?date=2026-12-20&format=json'
    WHOLE = json.dumps(dict(results=[dict(id=n) for n in range(500)], count=500)).encode()

    def fetch(self, answers):
        """(result or error, requests, pauses, cached files) of one Sources.get against canned answers."""
        requests, pauses, answers = [], [], list(answers)

        def urlopen(request, timeout):
            requests.append(request)
            return contextlib.closing(io.BytesIO(answers.pop(0)))
        with tempfile.TemporaryDirectory() as base, contextlib.redirect_stderr(io.StringIO()), \
                mock.patch.object(dataset, 'CACHE', base), mock.patch('time.sleep', pauses.append), \
                mock.patch.object(dataset.urllib.request, 'urlopen', urlopen):
            try:
                result = dataset.Sources().get('ripe-archive', self.URL, public=False)
            except ValueError as error:
                result = error
            return result, requests, pauses, os.listdir(base)

    def test_a_broken_answer_is_fetched_again_until_it_is_whole(self):
        packed = gzip.compress(self.WHOLE)
        cut = self.WHOLE[:self.WHOLE.index(b'], "count"')]
        result, requests, pauses, cached = self.fetch([cut, gzip.compress(cut), packed[:-40], packed])
        self.assertEqual(result, self.WHOLE)
        self.assertEqual(pauses, [5, 10, 15])
        self.assertEqual({r.get_header('Accept-encoding') for r in requests}, {'gzip'})
        self.assertEqual(sorted(cached), ['ripe-archive.gz', 'ripe-archive.gz.json'])

    def test_an_answer_that_stays_broken_is_an_error_and_not_cached(self):
        result, requests, _, cached = self.fetch([self.WHOLE + b'{}'] * 5)
        self.assertIsInstance(result, ValueError)
        self.assertEqual((len(requests), cached), (5, []))


class DatasetVersions(unittest.TestCase):
    """Dataset v2: stable ids across versions; the README compares plugins on one core, the newest complete one."""

    def test_stable_id_follows_the_address_and_never_holds_a_volunteer_address(self):
        from bench import dataset
        tor = dict(cohort='tor', source='torproject-bulk-exit-list', ip='192.0.2.7', family=4, evidence={})
        self.assertEqual(dataset.stable_id(tor), dataset.stable_id(dict(tor, evidence=dict(x=1))))
        self.assertNotEqual(dataset.stable_id(tor), dataset.stable_id(dict(tor, ip='192.0.2.8')))
        home = dict(cohort='residential', source='ripe-atlas', ip='198.51.100.4', family=4, evidence=dict(probe_id=42))
        moved = dict(home, ip='198.51.100.99')  # the probe got a new address: same probe, same id
        self.assertEqual(dataset.stable_id(home), dataset.stable_id(moved))
        self.assertNotIn('198.51', dataset.stable_id(home))

    def test_readme_waits_until_every_plugin_is_on_the_new_core(self):
        from bench import latest
        base = tempfile.mkdtemp()

        def run(run_id, version, products):
            folder = os.path.join(base, str(run_id))
            os.makedirs(os.path.join(folder, 'detection'))
            json.dump(dict(products=products, environment=dict(started='2026-10-12T00:30:00+00:00', dataset=version,
                                                                keys_present=dict(proxycheck=False, vpnapi=False))),
                      open(os.path.join(folder, 'manifest.json'), 'w'))
            rows = [dict(subject=f's{i}', cohort='tor', label='tor', attempt=0, products={p: dict(blocked=True) for p in products})
                    for i in range(3)]
            json.dump(dict(profile='enforce', chunk=None, rows=rows),
                      open(os.path.join(folder, 'detection', 'enforce.json'), 'w'))
        run(1, 'v1', ['foxgate', 'kaurivpn'])
        run(2, '2026-10-12', ['kaurivpn'])
        saved = latest.runs, latest.dataset.public_items, latest.dataset.core_of
        latest.dataset.public_items = lambda version: [{}] * 3
        latest.dataset.core_of = lambda version: 'v1' if version == 'v1' else '2026-W42'
        try:
            latest.runs = lambda repo, limit: [dict(id=2), dict(id=1)]
            chosen, _, _ = latest.select('x', base)
            self.assertEqual({p: s[0][0] for p, s in chosen['detection'].items()}, {'foxgate': '1', 'kaurivpn': '1'})
            run(3, '2026-10-13', ['foxgate'])
            latest.runs = lambda repo, limit: [dict(id=3), dict(id=2), dict(id=1)]
            chosen, _, _ = latest.select('x', base)
            self.assertEqual({p: s[0][0] for p, s in chosen['detection'].items()}, {'foxgate': '3', 'kaurivpn': '2'})
        finally:
            latest.runs, latest.dataset.public_items, latest.dataset.core_of = saved


class FreshnessOnV2(unittest.TestCase):
    """A new freshness record for a v2 run checks that version's subjects and names it."""

    def test_new_record_for_a_v2_version(self):
        from bench import freshness
        saved = (freshness.tor_exits, freshness.proxifly_ips, freshness.subjects, freshness.RECORDS)
        seen = []
        freshness.tor_exits = lambda start: ({'192.0.2.1'}, 'file')
        freshness.proxifly_ips = lambda start: ({'192.0.2.9'}, dict(commit='abc', date='2026-10-13T00:00:00Z'))
        freshness.subjects = lambda version: seen.append(version) or {'t1': ('tor', '192.0.2.1'), 'p1': ('proxy', '192.0.2.2')}
        freshness.RECORDS = tempfile.mkdtemp()
        try:
            record = freshness.check('2026-10-13T08:00:00+00:00', version='2026-10-13')
        finally:
            freshness.tor_exits, freshness.proxifly_ips, freshness.subjects, freshness.RECORDS = saved
        self.assertEqual(seen, ['2026-10-13'])
        self.assertEqual(record['dataset'], '2026-10-13')
        self.assertEqual(list(record['stale']), ['p1'])


class UngradedAndContested(unittest.TestCase):
    """A probe leaving through WARP is shown apart and not graded; a contested address counts for no one."""

    def test_relay_probe_moves_to_its_group_and_contested_drops_out(self):
        from bench import overview
        run = os.path.join(tempfile.mkdtemp(), 'run')
        os.makedirs(os.path.join(run, 'detection'))
        json.dump(dict(products=['foxgate'], environment=dict(started='2026-10-07T09:40:16+00:00')),
                  open(os.path.join(run, 'manifest.json'), 'w'))
        # v1 ids: 0366 leaves through Cloudflare WARP, 0377 is contested (Mysterium exit), 0001 is an ordinary home.
        rows = [dict(subject=sid, cohort='residential', label='non_vpn', attempt=0, products={'foxgate': dict(blocked=True)})
                for sid in ('residential-0366', 'residential-0377', 'residential-0001')]
        json.dump(dict(profile='enforce', rows=rows), open(os.path.join(run, 'detection', 'enforce.json'), 'w'))
        saved = os.environ.get('BENCH_FRESHNESS')
        os.environ['BENCH_FRESHNESS'] = 'off'
        try:
            det = overview.detection([run])
        finally:
            if saved is None:
                os.environ.pop('BENCH_FRESHNESS')
            else:
                os.environ['BENCH_FRESHNESS'] = saved
        self.assertEqual(det['cohorts']['privacy_relay'], dict(n=1, blocked={'foxgate': 1}))
        self.assertEqual(det['cohorts']['residential'], dict(n=1, blocked={'foxgate': 1}))
        self.assertEqual(det['contested'], 1)


class StaleAddresses(unittest.TestCase):
    """bench.freshness: a Tor exit that had left the exit list when a run started counts for no one."""

    def test_stale_tor_exit_is_left_out_of_detection_and_services(self):
        from bench import freshness, overview
        base = tempfile.mkdtemp()
        saved = freshness.RECORDS
        freshness.RECORDS = os.path.join(base, 'freshness')
        os.makedirs(freshness.RECORDS)
        started = '2026-10-07T09:40:16+00:00'
        json.dump(dict(started=started, stale={'tor-0001': 'not on the Tor exit list at the run start'}),
                  open(freshness.record_path(freshness.parse_time(started)), 'w'))
        run = os.path.join(base, 'run')
        os.makedirs(os.path.join(run, 'detection'))
        os.makedirs(os.path.join(run, 'providers'))
        json.dump(dict(products=['foxgate'], environment=dict(started=started)), open(os.path.join(run, 'manifest.json'), 'w'))
        rows = [dict(subject=f'tor-000{i}', cohort='tor', label='tor', attempt=0, products={'foxgate': dict(blocked=i == 2)})
                for i in (1, 2)]
        json.dump(dict(profile='enforce', rows=rows), open(os.path.join(run, 'detection', 'enforce.json'), 'w'))
        entry = dict(name='zowi', caught=1, bad=2, refused=0, good=0, subjects=2, answered=2, ms_p50=100)
        json.dump(dict(meta=dict(started=started, subjects=2), services=dict(zowi=entry), chains=[]),
                  open(os.path.join(run, 'providers', 'summary.json'), 'w'))
        with open(os.path.join(run, 'providers', 'answers.jsonl'), 'w') as handle:
            for i, verdict in ((1, 'positive'), (2, 'negative')):
                handle.write(json.dumps(dict(service='zowi', id=f'tor-000{i}', cohort='tor', label='tor', verdict=verdict)) + '\n')
        saved_env = os.environ.get('BENCH_FRESHNESS')
        os.environ['BENCH_FRESHNESS'] = 'off'
        try:
            det = overview.detection([run])
            prov = overview.providers([run])
        finally:
            freshness.RECORDS = saved
            if saved_env is None:
                os.environ.pop('BENCH_FRESHNESS')
            else:
                os.environ['BENCH_FRESHNESS'] = saved_env
        self.assertEqual(det['cohorts']['tor'], dict(n=1, blocked={'foxgate': 1}))
        self.assertEqual(det['stale'], {'tor': 1})
        self.assertEqual((prov['services']['zowi']['caught'], prov['services']['zowi']['bad']), (0, 1))
        self.assertEqual(overview.stale_note(prov['stale']), '1 Tor exit')


class ServiceDownDuringRun(unittest.TestCase):
    def test_ten_timeouts_in_a_row_stop_the_service(self):
        from bench import providers as p
        calls = []
        def fetch(url, headers):
            calls.append(url)
            raise TimeoutError('timed out')
        service = next(s for s in p.SERVICES if s.id == 'zowi')
        items = [dict(id=f's{i}', ip='45.90.28.7', cohort='tor', label='vpn') for i in range(50)]
        out, _ = p.run_service(service, items, sleep=lambda s: None, fetch=fetch)
        self.assertEqual(len(calls), p.UNAVAILABLE_AFTER)
        self.assertEqual(sum(r.get('error') == 'unavailable' for r in out), 50 - p.UNAVAILABLE_AFTER)
        summary = p.summarize(out, items)
        self.assertTrue(summary['zowi']['unavailable'])

    def test_readme_keeps_the_earlier_result_of_a_service_that_was_down(self):
        from bench import latest, score
        base = tempfile.mkdtemp()
        entry = lambda caught, errors: dict(name='zowi', caught=caught, bad=382, refused=2, good=310, subjects=692,
                                            answered=692 - sum(errors.values()), ms_p50=272, errors=errors,
                                            caught_ci=None, refused_ci=None)
        for run_id, started, zowi in ((2, '2026-10-07T13:00:00+00:00', entry(0, {'timeout': 10, 'unavailable': 682})),
                                      (1, '2026-10-07T09:00:00+00:00', entry(339, {}))):
            folder = os.path.join(base, str(run_id), 'providers')
            os.makedirs(folder)
            json.dump(dict(meta=dict(started=started, subjects=692), services=dict(zowi=zowi), chains=[]),
                      open(os.path.join(folder, 'summary.json'), 'w'))
            json.dump(dict(products=[], environment=dict(started=started)), open(os.path.join(base, str(run_id), 'manifest.json'), 'w'))
        saved = latest.runs
        latest.runs = lambda repo, limit: [dict(id=2), dict(id=1)]
        try:
            chosen, providers, profile = latest.select('x', base)
        finally:
            latest.runs = saved
        dirs = latest.merge(chosen, providers, profile, base)
        merged = json.load(open(os.path.join(dirs['providers'][0], 'providers', 'summary.json')))
        self.assertEqual(merged['services']['zowi']['caught'], 339)
        self.assertEqual(merged['services']['zowi']['from_date'], '2026-10-07')
        # A service the newest run left out, from the same day, carries no "earlier run" tag.
        json.dump(dict(meta=dict(started='2026-10-07T09:00:00+00:00', subjects=692), chains=[],
                       services=dict(zowi=entry(339, {}), ipquery=dict(entry(0, {}), name='IPQuery'))),
                  open(os.path.join(base, '1', 'providers', 'summary.json'), 'w'))
        latest.runs = lambda repo, limit: [dict(id=2), dict(id=1)]
        try:
            chosen, providers, profile = latest.select('x', base)
        finally:
            latest.runs = saved
        merged = json.load(open(os.path.join(latest.merge(chosen, providers, profile, tempfile.mkdtemp())['providers'][0], 'providers', 'summary.json')))
        self.assertNotIn('from_date', merged['services']['ipquery'])
        self.assertEqual(merged['services']['zowi']['from_date'], '2026-10-07')
        self.assertTrue(score.unavailable(entry(0, {'timeout': 10, 'unavailable': 682})))

    def test_a_kept_service_does_not_cut_the_newest_run_down_to_its_addresses(self):
        # 6 December 2026: two services down in the newest run kept their result from a run on another draw of the
        # dataset, and every service was counted on the 206 addresses both draws shared instead of 829.
        from bench import latest, overview
        base = tempfile.mkdtemp()
        draws = {2: [f'vpn-{i:03d}' for i in range(10)] + [f'home-{i:03d}' for i in range(6)],
                 1: [f'vpn-{i:03d}' for i in range(8, 14)] + [f'home-{i:03d}' for i in range(4, 8)]}
        def entry(name, answered, n):
            return dict(name=name, caught=0, bad=0, refused=0, good=0, subjects=n, answered=answered, ms_p50=80,
                        errors={} if answered else {'timeout': 10, 'unavailable': n - 10}, caught_ci=None, refused_ci=None)
        runs = {2: ('2026-12-06T07:20:55+00:00', dict(ipquery=True, kauri=False)),
                1: ('2026-11-29T07:12:55+00:00', dict(ipquery=True, kauri=True))}
        for run_id, (started, up) in runs.items():
            folder = os.path.join(base, str(run_id), 'providers')
            os.makedirs(folder)
            ids = draws[run_id]
            json.dump(dict(meta=dict(started=started, subjects=len(ids)), chains=[],
                           services={sid: entry(sid, len(ids) if ok else 0, len(ids)) for sid, ok in up.items()}),
                      open(os.path.join(folder, 'summary.json'), 'w'))
            with open(os.path.join(folder, 'answers.jsonl'), 'w') as handle:
                for sid, ok in up.items():
                    for i in ids:
                        label = 'vpn' if i.startswith('vpn') else 'non_vpn'
                        row = dict(service=sid, id=i, cohort=label, label=label)
                        if ok:
                            row['verdict'] = 'positive' if label == 'vpn' else 'negative'
                        handle.write(json.dumps(row) + '\n')
            json.dump(dict(products=[], environment=dict(started=started, dataset='v2')),
                      open(os.path.join(base, str(run_id), 'manifest.json'), 'w'))
        saved, saved_env = latest.runs, os.environ.get('BENCH_FRESHNESS')
        latest.runs = lambda repo, limit: [dict(id=2), dict(id=1)]
        os.environ['BENCH_FRESHNESS'] = 'off'
        try:
            chosen, providers, profile = latest.select('x', base)
            prov = overview.providers(latest.merge(chosen, providers, profile, base)['providers'])
        finally:
            latest.runs = saved
            if saved_env is None:
                os.environ.pop('BENCH_FRESHNESS')
            else:
                os.environ['BENCH_FRESHNESS'] = saved_env
        counts = lambda sid: {k: prov['services'][sid][k] for k in ('subjects', 'bad', 'caught', 'good', 'refused')}
        # The newest run's service on all 16 addresses of its draw, the kept one on all 10 of its own; not both on 4.
        self.assertEqual(counts('ipquery'), dict(subjects=16, bad=10, caught=10, good=6, refused=0))
        self.assertEqual(counts('kauri'), dict(subjects=10, bad=6, caught=6, good=4, refused=0))
        self.assertEqual(prov['services']['kauri']['from_date'], '2026-11-29')
        self.assertEqual(prov['shared'], 16)


class AdaptivePacing(unittest.TestCase):
    """bench.heavy.Pacer: a plugin that decides at login moves on fast; one that kicks after the join keeps its window."""

    def run_subjects(self, pacer, outcomes):
        windows = []
        for outcome in outcomes:
            window = pacer.window({})
            windows.append(window)
            marks = dict(joined=100.0, decided=100.0 + 1000 * outcome[1]) if outcome[0] == 'DENY_PLAY' else {}
            pacer.observe(dict(outcome=outcome[0], marks=marks), window)
        return windows

    def test_login_decider_gets_the_short_window_after_calibration(self):
        from bench import heavy
        p = heavy.Pacer()
        windows = self.run_subjects(p, [('ALLOW', 0)] * 40)
        self.assertTrue(all(w == heavy.OBSERVE_S for w in windows[:heavy.CALIBRATION]))
        self.assertEqual(windows[heavy.CALIBRATION], heavy.OBSERVE_MIN_S)
        self.assertEqual(windows[heavy.PROBE_EVERY * 3 - 1], heavy.OBSERVE_S)  # every 10th subject is a full probe

    def test_late_kick_widens_the_window(self):
        from bench import heavy
        p = heavy.Pacer()
        self.run_subjects(p, [('DENY_PLAY', 1.2)] + [('ALLOW', 0)] * 25)
        self.assertAlmostEqual(p.observe_s, 2.4)
        self.run_subjects(p, [('DENY_PLAY', 6.0)])
        self.assertEqual(p.observe_s, heavy.OBSERVE_S)

    def test_interval_backs_off_on_provider_errors_and_recovers(self):
        from bench import heavy
        p = heavy.Pacer()
        p.after(['ip-api.com'])
        self.assertAlmostEqual(p.interval, heavy.INTERVAL_START_S * 1.5)
        for _ in range(20):
            p.after([])
        self.assertAlmostEqual(p.interval, heavy.INTERVAL_START_S * 1.5 / 1.25)

    def test_fixed_mode_keeps_the_old_pacing(self):
        from bench import heavy
        p = heavy.Pacer(fixed=True)
        self.assertTrue(all(w == heavy.OBSERVE_S for w in self.run_subjects(p, [('ALLOW', 0)] * 30)))
        p.after(['x'])
        self.assertEqual(p.interval, heavy.SUBJECT_INTERVAL_S)


class RetryRowsPerProduct(unittest.TestCase):
    def test_a_retry_replaces_only_the_product_it_retried(self):
        from bench import report
        rows = [dict(subject='s1', cohort='tor', label='vpn', attempt=0, products=dict(a=dict(blocked=False), b=dict(blocked=True))),
                dict(subject='s1', cohort='tor', label='vpn', attempt=1, products=dict(a=dict(blocked=True)))]
        final = report.headline_rows(dict(rows=rows))
        self.assertEqual(final[0]['products'], dict(a=dict(blocked=True), b=dict(blocked=True)))


class SharedPacing(unittest.TestCase):
    def test_call_site_full_window_and_after_join_plugins(self):
        from bench import pacing
        pacing._shared.clear()
        windows = [pacing.watch('connection-guard-061', 4.0) for _ in range(pacing.CALIBRATION)]
        self.assertTrue(all(w == 4.0 for w in windows))                      # calibration uses the site's full window
        self.assertEqual(pacing.watch('connection-guard-061', 4.0), pacing.OBSERVE_MIN_S)
        self.assertEqual(pacing.watch('connection-guard-061', 1.0), 1.0)      # never longer than the site's window
        late = [pacing.watch('kaurivpn', 8.0) for _ in range(pacing.CALIBRATION + 5)]
        self.assertTrue(all(w == 8.0 for w in late))                          # decides after the join: always full


class CommandSettle(unittest.TestCase):
    def run_command(self, lines_after):
        import asyncio, time
        from bench import servers

        class Stdin:
            def write(self, data): pass
            async def drain(self): pass

        server = servers.Server.__new__(servers.Server)
        server.lines = []
        server.process = type('P', (), {'stdin': Stdin()})()

        async def scenario():
            async def printer():
                for delay, text in lines_after:
                    await asyncio.sleep(delay)
                    server.lines.append((time.monotonic(), text))
            task = asyncio.ensure_future(printer())
            started = time.monotonic()
            out = await server.command('cg reload', settle=4.0)
            await task
            return time.monotonic() - started, out
        return asyncio.run(scenario())

    def test_answer_ends_the_wait_after_a_quiet_spell(self):
        took, out = self.run_command([(0.1, 'Reloaded.')])
        self.assertEqual(out, ['Reloaded.'])
        self.assertLess(took, 2.0)

    def test_silence_waits_the_full_settle(self):
        took, out = self.run_command([])
        self.assertEqual(out, [])
        self.assertGreaterEqual(took, 3.9)


class JarvisMeasurement(unittest.TestCase):
    def test_player_names_look_real_and_never_repeat(self):
        from bench import scenarios
        names = [scenarios.player_name(i) for i in range(5000)]
        self.assertEqual(len(set(names)), len(names))
        for name in names:
            self.assertRegex(name, r'^[A-Za-z0-9_]{3,16}$')
            self.assertNotRegex(name, r'\d{3,}')  # no series numbers like jarvis000123
        self.assertNotEqual(scenarios.player('jarvis')[:6], 'jarvis')

    def test_licence_key_goes_in_as_itself_and_is_masked_in_results(self):
        env = engine.KEYS['jarvis'][0]
        canaries = engine.make_canaries(seed=0)
        old = os.environ.pop(env, None)
        try:
            self.assertEqual(engine.substitute('{licence:jarvis}', canaries), canaries['jarvis'])
            os.environ[env] = 'REALKEY0123456789ABCDEF0123456789'
            self.assertEqual(engine.substitute('{licence:jarvis}', canaries), 'REALKEY0123456789ABCDEF0123456789')
            self.assertEqual(engine.substitute('{canary:proxycheck}', canaries), canaries['proxycheck'])
            from bench.__main__ import Recorder
            recorder = Recorder.__new__(Recorder)
            recorder.subject_map, recorder._sorted = {}, []
            self.assertEqual(recorder.redact('key: REALKEY0123456789ABCDEF0123456789'), 'key: <SECRET:jarvis>')
        finally:
            os.environ.pop(env, None)
            if old is not None:
                os.environ[env] = old

    def test_withheld_products_stay_out_of_the_overview(self):
        from bench import latest
        self.assertTrue(latest.withheld('jarvis'))
        self.assertFalse(latest.withheld('connection-guard-061'))
        adapter = json.load(open(os.path.join(ROOT, 'products', 'jarvis.json')))
        self.assertEqual(adapter['profiles']['enforce']['edits'][0]['set']['key'], '{licence:jarvis}')


class SimulationMisses(unittest.TestCase):
    def test_unanswered_simulated_requests_are_counted_and_the_round_is_not_used(self):
        from bench import heavy, overview
        events = [dict(host='api.ipquery.io', subject_ip='198.51.100.1', source='missing', status=504),
                  dict(host='api.zowi.gay', subject_ip='198.51.100.2', source='template', status=200)]
        subjects = [dict(ip='198.51.100.1'), dict(ip='198.51.100.2')]
        record = heavy.summarize([dict(outcome='ALLOW')] * 2, events, ['api.ipquery.io', 'api.zowi.gay'], subjects)
        self.assertEqual(record['template_misses'], {'api.ipquery.io': 1})
        with tempfile.TemporaryDirectory() as folder:
            os.makedirs(os.path.join(folder, 'performance'))
            for i, misses in enumerate(({'api.ipquery.io': 7}, {}, {})):
                burst = dict(record, template_misses=misses, subjects_checked=128 if misses else 1000)
                json.dump(dict(product='connection-guard-061', platform='velocity', round=i, burst=burst),
                          open(os.path.join(folder, 'performance', f'r{i}.json'), 'w'))
            result = overview.performance([folder])['velocity']['connection-guard-061']
            self.assertEqual((result['rounds'], result['checked']), (2, 1000))


class AccessNetworkEvidence(unittest.TestCase):
    """A home or mobile probe counts only on a network shown to serve end users (bench.access)."""

    def networks(self, names=None):
        from bench.access import AccessNetworks
        apnic = {'Data': [
            {'AS': 3320, 'Description': 'DTAG - Deutsche Telekom AG', 'Users': 20_000_000},
            {'AS': 3320, 'Description': 'DTAG - Deutsche Telekom AG', 'Users': 500},  # a second country row adds up
            {'AS': 61046, 'Description': 'HZ-UK-AS - HZ Hosting Ltd', 'Users': 2926},
            {'AS': 40980, 'Description': 'TELEMATICA - Anexia Cloud Solutions GmbH', 'Users': 3503},
            {'AS': 6939, 'Description': 'HURRICANE - Hurricane Electric LLC', 'Users': 316_759},
            {'AS': 12555, 'Description': 'IMAQLIQ', 'Users': 0},
        ]}
        peeringdb = {'data': [{'asn': 12555, 'info_type': 'Content', 'info_types': ['Content'], 'name': 'IMAQLIQ'},
                              {'asn': 35432, 'info_type': 'Cable/DSL/ISP', 'info_types': ['Cable/DSL/ISP'], 'name': 'Cablenet'}]}
        names = names or {}
        whois = lambda ip: {'data': {'records': [[{'key': 'netname', 'value': names.get(ip, 'SOME-ISP-NET')}]]}}
        return AccessNetworks(apnic, peeringdb, whois)

    def test_networks_without_end_users_do_not_count(self):
        n = self.networks()
        self.assertEqual(n.check(12555, '203.0.113.5', {'home'})[0], 'no evidence of end users on the network')  # IMAQLIQ
        self.assertIsNone(n.check(35432, '203.0.113.6', {'home', 'cable'})[0])  # PeeringDB Cable/DSL/ISP
        reason, evidence = n.check(3320, '203.0.113.7', {'home'})
        self.assertIsNone(reason)
        self.assertEqual(evidence['apnic_users'], 20_000_500)

    def test_hosting_networks_count_only_for_customer_ranges(self):
        n = self.networks({'203.0.113.8': 'BG-HZHOSTING-20090706', '203.0.113.9': 'TELEMATICA-VULL Telematica DSL Internet Subscribers'})
        self.assertEqual(n.check(61046, '203.0.113.8', {'home'})[0], 'hosting network without a customer range')
        self.assertIsNone(n.check(40980, '203.0.113.9', {'mobile'})[0])
        self.assertEqual(n.check(40980, '203.0.113.10', {'mobile'})[0], 'hosting network without a customer range')

    def test_data_centre_ranges_tunnels_and_tags_never_count(self):
        n = self.networks({'203.0.113.11': 'DC-IMAQLIQ-NET-45-135-94-0'})
        self.assertEqual(n.check(3320, '203.0.113.11', {'home'})[0], 'hosting or data-centre range')
        self.assertEqual(n.check(6939, '2001:470:1f13:814::2', {'home'})[0], 'tunnel range')
        self.assertEqual(n.check(3320, '203.0.113.12', {'home', 'ipv6-tunnel'})[0], 'tag ipv6-tunnel')
        self.assertEqual(n.check(3320, '203.0.113.13', {'home', 'vm', 'homelab'})[0], 'tag vm')
        self.assertIsNone(n.check(3320, '203.0.113.14', {'home', 'homelab'})[0])  # a home lab at home still counts


class ProxyShield320(unittest.TestCase):
    """ProxyShield 3.2.0 (21 Dec 2026): own adapter, local PaperStream Intel copy as a MaxMind DB file, '-RELEASE'."""

    def test_adapter_pins_the_universal_jar_everywhere_and_upgrades_from_310(self):
        from bench import products
        adapter = products.adapter('proxyshield-320')
        pins = products.pins()
        self.assertEqual(set(adapter['pins'].values()), {'proxyshield-3.2.0-RELEASE'})
        self.assertEqual(pins['proxyshield-3.2.0-RELEASE']['version_type'], 'release')
        self.assertEqual(set(adapter['previous_pins'].values()), {'proxyshield-3.1.0+universal'})
        self.assertIn('proxyshield-3.1.0+universal', pins)
        # Fast admit is off by default from 3.2.0: no load profile, so the overview names no changed setting.
        self.assertIsNone(adapter.get('load_profile'))
        self.assertNotIn('no_fast_admit', adapter['profiles'])

    def test_nightly_and_default_runs_measure_320(self):
        from bench.__main__ import ALL_PRODUCTS
        self.assertIn('proxyshield-320', ALL_PRODUCTS)
        self.assertNotIn('proxyshield-310', ALL_PRODUCTS)
        workflow = open(os.path.join(ROOT, '.github', 'workflows', 'bench.yml')).read()
        self.assertIn('proxyshield-320', workflow)
        self.assertNotIn('proxyshield-310', workflow)

    def test_release_suffix_is_a_release(self):
        from bench import overview
        self.assertEqual(overview.display_version('3.2.0-RELEASE'), '3.2.0')
        self.assertEqual(overview.display_version('3.1.0+universal'), '3.1.0')
        self.assertEqual(overview.display_version('1.2.0-pre12'), '1.2.0-pre12')
        self.assertGreater(overview.version_key('3.2.0-RELEASE'), overview.version_key('3.2.0-pre1'))
        self.assertEqual(overview.version_key('3.2.0-RELEASE'), overview.version_key('3.2.0'))
        self.assertGreater(overview.version_key('3.2.0-RELEASE'), overview.version_key('3.1.0+universal'))
        self.assertEqual(overview.newest_only(['proxyshield-310', 'proxyshield-320', 'proxyshield']), ['proxyshield-320'])
        self.assertEqual(overview.product_names(['proxyshield-320'], {})['proxyshield-320'], 'ProxyShield 3.2.0')


class MaxMindDb(unittest.TestCase):
    NETWORKS = {
        '1.2.3.0/24': dict(vpn=True, proxy=False, tor=False, hosting=False, score=100, reasons=['vpn-operator']),
        '5.5.5.5/32': dict(vpn=False, proxy=False, tor=True, hosting=False, score=95, reasons=['tor-exit']),
        '7.7.7.0/28': dict(vpn=False, proxy=True, tor=False, hosting=False, score=80, network='end_user'),
        '9.9.9.0/24': dict(vpn=False, proxy=False, tor=False, hosting=True, score=55),
        '6.6.6.6/32': dict(vpn=True, proxy=False, tor=False, hosting=False, score=79),
        '2001:db8:1::/48': dict(vpn=True, proxy=False, tor=False, hosting=False, score=90, asn=-1, weight=0.5),
    }

    def test_round_trip_for_every_record_size(self):
        from bench import mmdb
        for size in (24, 28, 32):
            reader = mmdb.Reader(mmdb.write(self.NETWORKS, record_size=size, metadata=dict(build_epoch=1795674424)))
            self.assertEqual(reader.record_size, size)
            self.assertEqual(reader.build_epoch(), 1795674424)
            self.assertEqual(reader.get('1.2.3.77')['reasons'], ['vpn-operator'])
            self.assertTrue(reader.get('5.5.5.5')['tor'])
            self.assertEqual(reader.get('7.7.7.15')['network'], 'end_user')
            self.assertIsNone(reader.get('7.7.7.16'))
            self.assertEqual(reader.get('9.9.9.200')['score'], 55)
            self.assertIsNone(reader.get('8.8.8.8'))
            self.assertIsNone(reader.get('1.2.4.1'))
            v6 = reader.get('2001:db8:1:2::1')
            self.assertEqual((v6['score'], v6['asn'], v6['weight']), (90, -1, 0.5))
            self.assertIsNone(reader.get('2a01:4f8::1'))

    def test_ipv4_only_tree(self):
        from bench import mmdb
        reader = mmdb.Reader(mmdb.write({'5.5.5.5/32': dict(tor=True, score=95)}, ip_version=4))
        self.assertTrue(reader.get('5.5.5.5')['tor'])
        self.assertIsNone(reader.get('5.5.5.4'))
        self.assertIsNone(reader.get('2001:db8::1'))

    def test_long_strings_and_maps_use_extended_sizes(self):
        from bench import mmdb
        value = dict(note='x' * 300, reasons=['r%d' % i for i in range(40)])
        reader = mmdb.Reader(mmdb.write({'10.0.0.0/8': value}))
        self.assertEqual(reader.get('10.1.2.3'), value)

    def test_garbage_is_refused(self):
        from bench import mmdb
        with self.assertRaises(mmdb.InvalidDatabase):
            mmdb.Reader(b'\x01\x02\x03')

    def test_circularity_counts_what_the_product_refuses_from_the_file(self):
        import gzip
        from bench import heavy, mmdb
        body = gzip.compress(mmdb.write(self.NETWORKS))
        listed, reader = heavy.mmdb_listed(body, 80)
        self.assertGreater(reader.node_count, 0)
        self.assertTrue(listed(ipaddress.ip_address('1.2.3.77')))   # VPN operator, 100
        self.assertTrue(listed(ipaddress.ip_address('5.5.5.5')))    # Tor exit, 95
        self.assertTrue(listed(ipaddress.ip_address('7.7.7.1')))    # open proxy, 80: at block-score
        self.assertFalse(listed(ipaddress.ip_address('6.6.6.6')))   # VPN below block-score
        self.assertFalse(listed(ipaddress.ip_address('9.9.9.9')))   # hosting alone never refuses
        self.assertFalse(listed(ipaddress.ip_address('8.8.8.8')))
        self.assertTrue(listed(ipaddress.ip_address('2001:db8:1::5')))
        # An uncompressed file is read as well.
        self.assertTrue(heavy.mmdb_listed(mmdb.write(self.NETWORKS), 80)[0](ipaddress.ip_address('5.5.5.5')))

    def test_adapter_reads_paperstream_intel_as_a_database(self):
        from bench import products
        sources = products.adapter('proxyshield-320')['list_sources']
        databases = [s for s in sources if isinstance(s, dict)]
        self.assertEqual(databases, [dict(url='https://intel.paperstream.dev/feed/intel-lite.mmdb.gz', format='mmdb', min_score=80)])
