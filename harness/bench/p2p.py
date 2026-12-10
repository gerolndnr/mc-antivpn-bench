"""Residential VPN exits (cohort `residential_vpn`, METHODOLOGY 6): addresses that MysteriumVPN, a peer-to-peer VPN,
hands out as residential exits on the day a dataset version is built.

Ground truth comes from the operator: a connect through MysteriumVPN's subscription API (the one its own CLI uses,
github.com/mysteriumnetwork/mysteriumvpncli) allocates a node and answers with the node's exit address. The bench
disconnects at once and never opens the tunnel. On 30 November 2026 the reported exit was the real one for 12 of 12
tunnels that were opened to check.

Privacy: a residential exit is the home connection of the person who runs the node, so personal data. The public file
carries a keyed id (HMAC-SHA-256 with a key derived from ARTIFACT_KEY: a plain hash of an IPv4 address can be reversed
by trying all of them), the country and the draw time, never the address. The addresses stay in a private file that
leaves the dataset runner only encrypted (artifact `residential-vpn-private`); bench runs decrypt it, and their public
results show the id instead of the address (bench.__main__.Recorder).

Independence: the bench draws with a sign-in of its own (MYST_BENCH_REFRESH_TOKEN). Connection Guard's Intel Cloud
harvests the same network with other sign-ins and never sees the bench's draws; the bench never reads Intel's.

Switched on by the repository variable RESIDENTIAL_VPN=on; off, the day's version has no such cohort.
"""
import base64
import collections
import datetime
import hashlib
import hmac
import ipaddress
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

API = 'https://api.mysteriumvpn.com/api/v1'
CLIENT_ID = 'cli'
# What the connect call says about the client, as the official CLI sends it, naming the bench.
CLIENT = dict(os_type='linux-cli', cli_version='0.3.2', os_version='mc-antivpn-bench')
COHORT = 'residential_vpn'
TARGET = 60
# One sign-in gets a burst of about 50 connects, then about one a minute: 60 exits take about 15 minutes.
DEADLINE_S = 40 * 60
LIMITED_WAIT_S = 60
MAX_FAILED = 20
# An exit counts for runs that start within this time of its draw (bench.freshness): a home connection's address can
# change, and the next holder is somebody else.
FRESH_HOURS = 24
ID_CONTEXT = b'mc-antivpn-bench residential_vpn id v1'
SEALED_ARTIFACT = 'residential-vpn-private'


# ------------------------------------------------------------------ WireGuard key (RFC 7748, X25519)
_P = 2 ** 255 - 19


def x25519(scalar, u):
    """X25519(scalar, u) for 32-byte little-endian inputs (RFC 7748, section 5)."""
    k = bytearray(scalar)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    k = int.from_bytes(k, 'little')
    x1 = int.from_bytes(u, 'little') & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in reversed(range(255)):
        bit = (k >> t) & 1
        swap ^= bit
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a, b = (x2 + z2) % _P, (x2 - z2) % _P
        aa, bb = a * a % _P, b * b % _P
        e = (aa - bb) % _P
        c, d = (x3 + z3) % _P, (x3 - z3) % _P
        da, cb = d * a % _P, c * b % _P
        x3, z3 = (da + cb) ** 2 % _P, x1 * (da - cb) ** 2 % _P
        x2, z2 = aa * bb % _P, e * (aa + 121665 * e) % _P
    if swap:
        x2, x3, z2, z3 = x3, x2, z3, z2
    return (x2 * pow(z2, _P - 2, _P) % _P).to_bytes(32, 'little')


def wg_public_key():
    """A fresh WireGuard public key for one connect; the private half is thrown away (the tunnel is never opened)."""
    return base64.b64encode(x25519(os.urandom(32), (9).to_bytes(32, 'little'))).decode()


# ------------------------------------------------------------------ API
class SignInNeeded(Exception):
    """The token endpoint refused the refresh token: the owner has to sign the bench in again."""


class Api:
    def __init__(self, refresh_token, base=API, timeout=30):
        self.refresh_token, self.base, self.timeout, self.access = refresh_token, base, timeout, None

    def call(self, method, path, body=None, token=None):
        """(status, JSON or None, Retry-After seconds or None)."""
        headers = {'Accept': 'application/json', 'User-Agent': 'mc-antivpn-bench'}
        if body is not None:
            headers['Content-Type'] = 'application/json'
        if token:
            headers['Authorization'] = f'Bearer {token}'
        request = urllib.request.Request(self.base + path, method=method, headers=headers,
                                         data=None if body is None else json.dumps(body).encode())
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                status, raw, retry = response.status, response.read(), response.headers.get('Retry-After')
        except urllib.error.HTTPError as error:
            status, raw, retry = error.code, error.read(), error.headers.get('Retry-After')
        try:
            data = json.loads(raw) if raw else None
        except ValueError:
            data = None
        try:
            retry = float(retry) if retry else None
        except ValueError:
            retry = None
        return status, data, retry

    def sign_in(self):
        """An access token from the refresh token. A refresh answers with a new refresh token too; the old one stays
        valid (checked 30 November 2026), so the secret is never rewritten."""
        status, data, _ = self.call('POST', '/oauth/token', dict(grant_type='refresh_token', client_id=CLIENT_ID,
                                                                 refresh_token=self.refresh_token))
        if status in (400, 401, 403):
            raise SignInNeeded(f'refresh refused: HTTP {status}')
        if status != 200 or not isinstance(data, dict) or not isinstance(data.get('access_token'), str):
            raise RuntimeError(f'refresh failed: HTTP {status}')
        self.access = data['access_token']

    def locations(self, ip_type='residential'):
        """{country: nodes available now} for the subscription."""
        status, data, _ = self.call('GET', f'/connection/config/locations?ip_type={ip_type}', token=self.access)
        if status != 200 or not isinstance(data, list):
            raise RuntimeError(f'locations: HTTP {status}')
        out = {}
        for entry in data:
            country, total = entry.get('country'), entry.get('total')
            if isinstance(country, str) and len(country) == 2 and entry.get('is_available') is not False \
                    and isinstance(total, int) and total > 0:
                out[country.upper()] = total
        return out

    def connect(self, country, ip_type='residential', _again=True):
        """Connect to one node, read its exit, disconnect. dict(kind=exit|limited|quota|unauthorized|failed, ...)."""
        key = wg_public_key()
        status, data, retry = self.call('POST', '/connection/connect', dict(
            public_key=key, country=country, ip_type=ip_type, reset_connection=True, **CLIENT), token=self.access)
        data = data if isinstance(data, dict) else {}
        if status == 429:
            return dict(kind='limited', retry_after=retry)
        if status == 401:
            if _again:
                self.sign_in()
                return self.connect(country, ip_type, _again=False)
            return dict(kind='unauthorized')
        exit_ip = data.get('exit_ip')
        if status != 200 or not isinstance(exit_ip, str):
            return dict(kind='quota') if data.get('limit_exceeded') is True else dict(kind='failed', status=status)
        try:
            self.call('GET', f'/connection/disconnect?public_key={urllib.parse.quote(key, safe="")}', token=self.access)
        except OSError:
            pass  # the session ends with the next connect (reset_connection)
        if data.get('limit_exceeded') is True:
            return dict(kind='quota')
        kind = data.get('ip_type') if data.get('ip_type') in ('residential', 'hosting') else ip_type
        reported = data.get('country')
        return dict(kind='exit', ip=exit_ip, ip_type=kind,
                    country=reported.upper() if isinstance(reported, str) and len(reported) == 2 else country)


# ------------------------------------------------------------------ draw
def public_address(text):
    """The address in its one spelling, or None when it is not a public unicast address."""
    try:
        address = ipaddress.ip_address(text.strip())
    except ValueError:
        return None
    if getattr(address, 'ipv4_mapped', None):
        address = address.ipv4_mapped
    return str(address) if address.is_global and not address.is_multicast else None


def draw(api, target, rng, exclude=frozenset(), deadline_s=DEADLINE_S, clock=time.monotonic, sleep=time.sleep,
         now=lambda: datetime.datetime.now(datetime.timezone.utc), address=public_address):
    """Up to `target` distinct residential exits. A country is picked per connect, weighted by its nodes, so the
    cohort spreads over countries as the network does; the API picks the node. Returns (exits, stats)."""
    api.sign_in()
    totals = api.locations('residential')
    countries = sorted(totals)
    weights = [totals[c] for c in countries]
    stats = collections.Counter()
    exits = {}
    if not countries:
        return [], dict(pool=0, countries=0)
    end = clock() + deadline_s
    while len(exits) < target and clock() < end:
        country = rng.choices(countries, weights)[0]
        result = api.connect(country)
        stats['connects'] += 1
        kind = result['kind']
        if kind == 'limited':
            stats['limited'] += 1
            sleep(max(1.0, min(result.get('retry_after') or LIMITED_WAIT_S, end - clock())))
            continue
        if kind in ('quota', 'unauthorized'):
            stats[kind] += 1
            break
        if kind == 'failed':
            stats['failed'] += 1
            if stats['failed'] >= MAX_FAILED:
                break
            continue
        if result['ip_type'] != 'residential':
            stats['not_residential'] += 1
            continue
        ip = address(result['ip'])
        if ip is None:
            stats['not_public'] += 1
        elif ip in exclude:
            stats['on_other_cohorts'] += 1
        elif ip in exits:
            stats['repeat'] += 1
        else:
            exits[ip] = dict(ip=ip, country=result['country'], drawn_at=now().isoformat(timespec='seconds'))
    stats.update(pool=sum(weights), countries=len(countries))
    return list(exits.values()), dict(sorted(stats.items()))


# ------------------------------------------------------------------ items
def id_key(artifact_key):
    """The key of the public ids, derived from ARTIFACT_KEY (one secret fewer to keep; another purpose, another key)."""
    return hmac.new(artifact_key.encode(), ID_CONTEXT, hashlib.sha256).digest()


def stable_id(ip, key):
    return f'{COHORT}-{hmac.new(key, ip.encode(), hashlib.sha256).hexdigest()[:12]}'


def item(exit_, key):
    ip = exit_['ip']
    return dict(id=stable_id(ip, key), cohort=COHORT, label='vpn', ip=ip, family=ipaddress.ip_address(ip).version,
                source='mysterium', provider='mysteriumvpn', country=exit_['country'],
                evidence=dict(network='mysterium', ip_type='residential', drawn_at=exit_['drawn_at'],
                              ground_truth='exit_ip of a connect through the operator API'))


def public(entry):
    """The public form: no address, and where the address can be had (sealed, for bench runs only)."""
    out = {k: v for k, v in entry.items() if k != 'ip'}
    out['sealed'] = SEALED_ARTIFACT
    return out


def build(out_dir, private_file, exclude, rng, env=None, api=None, **draw_args):
    """Draws the day's residential VPN exits when switched on. Writes `residential_vpn.public.jsonl` into the
    version's directory and the addresses into `private_file`. Returns the manifest entry: counts and stats, or why
    nothing was drawn."""
    env = os.environ if env is None else env
    if env.get('RESIDENTIAL_VPN', 'off') != 'on':
        return dict(skipped='off (repository variable RESIDENTIAL_VPN)')
    if not env.get('MYST_BENCH_REFRESH_TOKEN'):
        return dict(skipped='no bench sign-in (secret MYST_BENCH_REFRESH_TOKEN)')
    if not env.get('ARTIFACT_KEY'):
        return dict(skipped='no ARTIFACT_KEY: the addresses could not be sealed')
    api = api or Api(env['MYST_BENCH_REFRESH_TOKEN'])
    target = int(env.get('RESIDENTIAL_VPN_TARGET') or TARGET)
    try:
        exits, stats = draw(api, target, rng, exclude, **draw_args)
    except SignInNeeded:
        return dict(skipped='the bench sign-in was refused: the owner has to sign it in again')
    except (OSError, RuntimeError) as error:
        return dict(skipped=f'MysteriumVPN API unavailable ({type(error).__name__}: {str(error)[:120]})')
    key = id_key(env['ARTIFACT_KEY'])
    items = sorted((item(e, key) for e in exits), key=lambda i: i['id'])
    os.makedirs(os.path.dirname(private_file), exist_ok=True)
    with open(private_file, 'w') as handle:
        for entry in items:
            handle.write(json.dumps(entry, sort_keys=True) + '\n')
    with open(os.path.join(out_dir, f'{COHORT}.public.jsonl'), 'w') as handle:
        for entry in items:
            handle.write(json.dumps(public(entry), sort_keys=True) + '\n')
    countries = collections.Counter(i['country'] for i in items)
    return dict(count=len(items), target=target, source='MysteriumVPN subscription API (connect, exit_ip)',
                drawn_from=min((i['evidence']['drawn_at'] for i in items), default=None),
                drawn_until=max((i['evidence']['drawn_at'] for i in items), default=None),
                countries=dict(sorted(countries.items())), stats=stats, sealed_artifact=SEALED_ARTIFACT,
                dataset_run=env.get('GITHUB_RUN_ID'),
                sha256_private=hashlib.sha256(open(private_file, 'rb').read()).hexdigest())
