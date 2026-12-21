"""One overview graphic of every result in one or more public result directories.

  python3 -m bench.overview results/<run-a> [results/<run-b> ...] --output results/<name> [--label id=Text] [--theme light]

Writes overview.html (self-contained: fonts embedded, no network) and, when Chrome or Chromium is available,
overview.png at 2x. Every product is drawn the same way; the accent marks the best value in a row, whoever has it. Each plugin appears once,
in its newest pinned version (--all-versions shows older ones too).
Sections appear only for the families present. Reads public JSON only (no imports that need the container).
"""
import argparse
import base64
import glob
import html
import json
import os
import shutil
import statistics
import subprocess

from . import dataset, freshness

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ASSETS = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'assets')
WIDTH = 1600
PRODUCT_ORDER = ['connection-guard-070', 'connection-guard-062', 'connection-guard-061', 'connection-guard-candidate', 'connection-guard', 'foxgate-pre12', 'foxgate', 'proxyshield-320', 'proxyshield-310', 'proxyshield', 'vpnguard', 'kaurivpn', 'jarvis',
                 'advancedantivpn']
CATCH = [('commercial_vpn', 'Commercial VPNs'), ('fresh_vpn', 'Newly added VPN servers'), ('vpn_v6', 'VPNs over IPv6'),
         ('tor', 'Tor exits'), ('proxy', 'Public proxies')]
SPARE = [('residential', 'Home connections'), ('residential_v6', 'Home connections, IPv6'), ('mobile_cgnat', 'Mobile networks')]
# Volunteers' probes that do not leave from a home connection (bench.dataset.ungraded): shown, never graded.
UNGRADED = [('privacy_relay', 'Privacy relay (Cloudflare WARP)'), ('tunnel', 'Tunnel through a data centre'),
            ('not_access', 'Not an access network (tunnel, hosting, campus)')]
FAULTS = [('control', 'Services healthy'), ('timeout', 'Services time out'), ('http_429', 'Rate limited (429)'),
          ('malformed', 'Broken answers'), ('incomplete', 'Cut-off answers')]
PLATFORMS = [('paper', 'Paper'), ('folia', 'Folia'), ('velocity', 'Velocity'), ('bungee', 'BungeeCord')]
REDIS_STEPS = [('redis_up', 'Up'), ('redis_refused', 'Refused'), ('redis_blackholed', 'Black-holed'), ('redis_restored', 'Restored'),
               ('started_while_down', 'Start while down')]
esc = html.escape


# ------------------------------------------------------------------ data
def records(dirs, family):
    out = []
    for d in dirs:
        for path in sorted(glob.glob(os.path.join(d, family, '*.json'))):
            with open(path) as handle:
                out.append(json.load(handle))
    return out


def product_names(ids, labels):
    pins = {}
    for name in ('modrinth-pins.json', 'candidate-pins.json', 'private-pins.json'):
        path = os.path.join(ROOT, 'products', name)
        if os.path.exists(path):
            pins.update(json.load(open(path)))
    out = {'none': 'No anti-VPN plugin'}
    for pid in ids:
        if pid in labels:
            out[pid] = labels[pid]
            continue
        path = os.path.join(ROOT, 'products', f'{pid}.json')
        if not os.path.exists(path):
            out[pid] = pid
            continue
        adapter = json.load(open(path))
        name = adapter['name'].replace(' AntiVPN (Free)', '')
        pin = (adapter.get('pins') or {}).get('velocity') or next(iter((adapter.get('pins') or {'': ''}).values()))
        version = display_version(pins.get(pin, {}).get('version'))
        out[pid] = name if any(ch.isdigit() for ch in name) or not version else f'{name} {version}'
    return out


def adapter_of(pid):
    path = os.path.join(ROOT, 'products', f'{pid}.json')
    return json.load(open(path)) if os.path.exists(path) else {}


def after_join(pid):
    """Plugins that let the player in and check afterwards (adapter `decides_after_join`): their login times are not
    decision times, so the graphic shows "after join" instead and never marks them best."""
    path = os.path.join(ROOT, 'products', f'{pid}.json')
    return os.path.exists(path) and bool(json.load(open(path)).get('decides_after_join'))


AFTER = '<span class="na">after join</span>'


def pin_of(pid):
    path = os.path.join(ROOT, 'products', f'{pid}.json')
    if not os.path.exists(path):
        return {}
    adapter = json.load(open(path))
    pin = (adapter.get('pins') or {}).get('velocity') or next(iter((adapter.get('pins') or {'': ''}).values()))
    pins = {}
    for name in ('modrinth-pins.json', 'candidate-pins.json', 'private-pins.json'):
        if os.path.exists(os.path.join(ROOT, 'products', name)):
            pins.update(json.load(open(os.path.join(ROOT, 'products', name))))
    return pins.get(pin, {})


# Suffixes that mark a release, not a pre-release (ProxyShield from 3.2.0: "3.2.0-RELEASE").
RELEASE_SUFFIXES = ('release', 'final', 'stable')


def display_version(version):
    """The version as the overview names it: no "+platform" part and no release suffix (3.2.0-RELEASE -> 3.2.0)."""
    version = (version or '').split('+')[0]
    main, _, pre = version.partition('-')
    return main if pre.lower() in RELEASE_SUFFIXES else version


def version_key(version):
    """1.2.0-pre10 < 1.2.0: numbers first, then a release above any pre-release of the same number."""
    import re
    main, _, pre = (version or '').partition('-')
    if pre.split('+')[0].lower() in RELEASE_SUFFIXES:
        pre = ''
    numbers = tuple(int(x) for x in re.findall(r'\d+', main))
    return numbers, 0 if pre else 1, tuple(int(x) for x in re.findall(r'\d+', pre))


def newest_only(products):
    """One entry per plugin: the highest pinned version (a release wins a tie with a candidate of the same number)."""
    by_project = {}
    for pid in products:
        pin = pin_of(pid)
        key = pin.get('project') or pid
        rank = (version_key(pin.get('version')), pin.get('version_type') != 'candidate')
        if key not in by_project or rank > by_project[key][0]:
            by_project[key] = (rank, pid)
    keep = {pid for _, pid in by_project.values()}
    return [pid for pid in products if pid in keep]


def project_of(pid):
    return pin_of(pid).get('project') or pid


def newest_of(by_product):
    """The entries of the newest version of each plugin in one family's results."""
    keep = set(newest_only(list(by_product)))
    return {pid: v for pid, v in by_product.items() if pid in keep}


def legacy_checked(rounds):
    """Runs before 13 Oct 2026 recorded players with a lookup, not players refused from the plugin's own list. Adding
    every refusal is exact when the refused players had no lookup (Connection Guard Intel) and at most too high, in
    the plugin's favour, when they had one."""
    values = []
    for r in rounds:
        b = r.get('burst') or {}
        if 'subjects_with_lookup' in b:
            denied = sum((b.get('outcomes') or {}).get(k, 0) for k in ('DENY_LOGIN', 'DENY_PLAY'))
            values.append(min(b.get('distinct_subjects') or 0, b['subjects_with_lookup'] + denied))
    return statistics.median(values) if values else None


def performance(dirs):
    """Per platform and product: the median across rounds of each value."""
    by = {}
    for r in records(dirs, 'performance'):
        if 'burst' not in r and 'cold' not in r:
            continue
        if any((r.get(phase) or {}).get('template_misses') for phase in ('cold', 'warm', 'stampede', 'burst')):
            continue  # the simulation left a service unanswered for this plugin only (heavy.summarize)
        by.setdefault(r.get('platform', 'velocity'), {}).setdefault(r['product'], []).append(r)
    med = lambda xs: statistics.median(xs) if xs else None
    out = {}
    for platform, products in by.items():
        for pid, rounds in products.items():
            def m(phase, *keys):
                values = []
                for r in rounds:
                    v = r.get(phase) or {}
                    for k in keys:
                        v = v.get(k) if isinstance(v, dict) else None
                    if isinstance(v, (int, float)):
                        values.append(v)
                return med(values)
            profiles = {r.get('profile') for r in rounds}
            out.setdefault(platform, {})[pid] = dict(
                rounds=len(rounds), profile=profiles.pop() if len(profiles) == 1 else None, burst_p95=m('burst', 'decision_ms', 'p95'),
                # Wave players the proxy cut off without a product decision (CLOSED, TIMEOUT; recorded from 8 October 2026).
                cut_off=med([sum(((r.get('burst') or {}).get('outcomes') or {}).get(k, 0) for k in ('CLOSED', 'TIMEOUT'))
                             for r in rounds if r.get('burst')]) or None, burst_p50=m('burst', 'decision_ms', 'p50'),
                # Runs before 13 Oct 2026 recorded only players with a lookup.
                checked=m('burst', 'subjects_checked') if any('subjects_checked' in (r.get('burst') or {}) for r in rounds) else legacy_checked(rounds),
                subjects=m('burst', 'distinct_subjects'),
                cold_p95=m('cold', 'decision_ms', 'p95'), warm_p50=m('warm', 'decision_ms', 'p50'),
                stampede=m('stampede', 'lookup_requests'), start=m('start', 'ready_s'),
                cpu=m('resources', 'cpu_seconds'), rss=m('resources', 'max_rss_mb'))
    return out


def ramps(dirs):
    """Per product the newest ramp (bench.heavy.ramp) on Velocity, newest run first in `dirs`."""
    out = {}
    for r in records(dirs, 'performance'):
        if r.get('ramp') and r.get('platform', 'velocity') == 'velocity' and not r.get('harness_error'):
            if any(step.get('template_misses') for step in r['ramp'].get('steps') or []):
                continue  # the simulation left a service unanswered for this plugin only, as in performance()
            out.setdefault(r['product'], dict(r['ramp'], profile=r.get('profile')))
    return out


def ramp_reason(step):
    """What broke a step, in a few words."""
    n = step.get('distinct_subjects') or 0
    parts = []
    decided = sum((step.get('outcomes') or {}).get(k, 0) for k in ('ALLOW', 'DENY_LOGIN', 'DENY_PLAY'))
    if n - decided > 0:
        parts.append(f'{num(n - decided)} of {num(n)} no decision')
    if n - (step.get('subjects_checked') or 0) > 0 and step.get('subjects_checked') is not None:
        parts.append(f'{num(n - step["subjects_checked"])} of {num(n)} unchecked')
    p95 = (step.get('decision_ms') or {}).get('p95')
    if p95 and p95 > 5000:
        parts.append(f'p95 {fmt_ms(p95)}')
    return ', '.join(parts)


def detection(dirs, profile=None):
    """One profile's detection, chunks merged, final attempt per subject: `profile`, or the headline one (proxycheck_key
    if measured, else enforce)."""
    by, keyless = {}, set()
    for d in dirs:
        manifest = os.path.join(d, 'manifest.json')
        manifest = json.load(open(manifest)) if os.path.exists(manifest) else {}
        env = manifest.get('environment') or {}
        # Stable ids, so products measured on different dataset versions meet on the addresses they share; probes
        # that leave through a relay or a data centre move to an ungraded group.
        version = dataset.run_version(manifest)
        ids, items = dataset.stable_ids(version), dataset.items_by_id(version)
        for r in records([d], 'detection'):
            if 'rows' not in r:
                continue
            by.setdefault(r.get('profile', 'enforce'), []).extend(
                dict(row, subject=ids.get(row['subject'], row['subject']),
                     cohort=(dataset.ungraded(items.get(row['subject'])) or (row['cohort'],))[0]) for row in r['rows'])
            if (env.get('keys_present') or {}).get('proxycheck') is False and r.get('profile', 'enforce') == 'enforce':
                keyless |= {p for row in r['rows'] for p in row['products']}
    if not by:
        return None
    if profile is not None:
        if profile not in by:
            return None
    else:
        profile = 'proxycheck_key' if 'proxycheck_key' in by else 'enforce' if 'enforce' in by else next(iter(by))
    # Final attempt per subject and product: products can come from different runs (bench.latest).
    final, attempts = {}, {}
    for row in by[profile]:
        entry = final.setdefault(row['subject'], dict(cohort=row['cohort'], products={}))
        for pid, result in row['products'].items():
            if row['attempt'] >= attempts.get((row['subject'], pid), -1):
                attempts[(row['subject'], pid)] = row['attempt']
                entry['products'][pid] = result
    # Every product is counted on the same addresses: those measured for all of them (runs on different dataset
    # versions share the week's core and part of the day's Tor exits and proxies).
    everyone = {p for r in final.values() for p in r['products']}
    unshared = {sid for sid, r in final.items() if set(r['products']) != everyone}
    # Tor exits and proxies that had left their list when one of these runs started count for no one (bench.freshness).
    stale = freshness.stale(dirs)
    disputed = set(dataset.contested()) & set(final)
    for sid in set(stale) | unshared | disputed:
        final.pop(sid, None)
    rows = list(final.values())
    products = sorted({p for r in rows for p in r['products']}, key=lambda p: PRODUCT_ORDER.index(p) if p in PRODUCT_ORDER else 99)
    cohorts = {}
    for cid, _ in CATCH + SPARE + UNGRADED:
        subset = [r for r in rows if r['cohort'] == cid]
        if subset:
            cohorts[cid] = dict(n=len(subset), blocked={p: sum(1 for r in subset if r['products'].get(p, {}).get('blocked')) for p in products})
    # Measured without any key (METHODOLOGY 5), for plugins that ask ProxyCheck: its free 100 lookups a day per server
    # end their lookups.
    unnormalized = {p for p in keyless if 'proxycheck.io' in (adapter_of(p).get('lookup_hosts') or [])}
    return dict(profile=profile, subjects=len(rows), products=products, cohorts=cohorts, unnormalized=unnormalized,
                stale=stale_counts(stale), unshared=len(unshared - set(stale)), contested=len(disputed))


def stale_note(counts):
    """'14 Tor exits and 5 public proxies' from stale counts, or ''."""
    names = (('tor', 'Tor exit', 'Tor exits'), ('proxy', 'public proxy', 'public proxies'))
    parts = [f'{counts[c]} {one if counts[c] == 1 else many}' for c, one, many in names if counts.get(c)]
    return ' and '.join(parts)


def stale_counts(stale):
    """Stale subjects per cohort ('tor', 'proxy'), from their ids."""
    out = {}
    for sid in stale:
        cohort = sid.rsplit('-', 1)[0]
        out[cohort] = out.get(cohort, 0) + 1
    return out


def failure(dirs):
    out = {}
    for r in records(dirs, 'failure'):
        during = r.get('during') or {}
        if r.get('fault') not in dict(FAULTS):
            continue
        ok = bool(during) and all(during.get(k, {}).get('blocked') for k in ('vpn', 'tor') if k in during) and 'vpn' in during
        home = during.get('residential') or {}
        out.setdefault(r['product'], {})[r['fault']] = dict(ok=ok, home_ms=home.get('decision_ms'), home_allowed=home.get('blocked') is False)
    return out


def expected(join):
    blocked = str(join.get('outcome', '')).startswith('DENY')
    return blocked == (join.get('label') != 'non_vpn')


def functional(dirs):
    out = {}
    for r in records(dirs, 'platform'):
        joins = r.get('result') if isinstance(r.get('result'), list) else []
        ok = None if r.get('harness_error') and not joins else (not r.get('load_failure') and bool(joins) and all(map(expected, joins)))
        out.setdefault(r['product'], {}).setdefault('platform', {})[r['platform']] = ok
    # Blocking out of the box is reported on its own: a shipped default that only reviews is a policy choice, and after an
    # upgrade the operator's previous settings decide, so neither counts against "installs" or "keeps settings".
    for family, check in (('clean-install', lambda r: None if r.get('harness_error') and not r.get('result') else
                           bool((r.get('result') or {}).get('data_dir_created')) and not r.get('load_failure')),
                          ('out-of-box', lambda r: None if not (r.get('result') or {}).get('joins') else
                           all(map(expected, r['result']['joins']))),
                          ('upgrade', lambda r: None if r.get('applicable') is False or r.get('marker_preserved') is None else
                           r.get('marker_preserved') is True),
                          ('invalid-reload', reload_ok),
                          ('secrets', lambda r: None if r.get('harness_error') else not (r.get('findings') or []))):
        for r in records(dirs, 'clean-install' if family == 'out-of-box' else family):
            out.setdefault(r['product'], {}).setdefault(family, []).append(check(r))
    return out


def reload_ok(r):
    result = r.get('result') or {}
    if not result:
        return None
    if not result.get('process_alive'):
        return False
    if not result['before']['outcome'].startswith('DENY'):
        return None
    return result['after_positive']['outcome'].startswith('DENY') and result['after_negative']['outcome'] == 'ALLOW'


def redis(dirs):
    out = {}
    for r in records(dirs, 'redis'):
        if r.get('applicable') is False:
            out[r['product']] = None
            continue
        steps = {}
        for sid, _ in REDIS_STEPS:
            step = (r.get('steps') or {}).get(sid)
            if step:
                steps[sid] = step.get('alive', True) is not False and all(
                    expected(j) and (j.get('decision_ms') or 0) < 10000 for j in step.get('joins', []))
        out[r['product']] = steps
    return out


def providers(dirs):
    """The services summary. When some Tor exits or proxies were stale at a run start (bench.freshness), every
    service is recounted from its answers without them."""
    for d in dirs:
        path = os.path.join(d, 'providers', 'summary.json')
        if os.path.exists(path):
            summary = json.load(open(path))
            break
    else:
        return None
    stale = freshness.stale(dirs)
    answers = []
    for d in dirs:
        path = os.path.join(d, 'providers', 'answers.jsonl')
        manifest = os.path.join(d, 'manifest.json')
        if os.path.exists(path):
            answers.append((path, dataset.stable_ids(dataset.run_version(json.load(open(manifest)) if os.path.exists(manifest) else {}))))
    if answers:
        from .score import score, score_range, wilson
        contested = dataset.contested()
        by_service = {}
        for path, ids in answers:
            for line in open(path):
                row = json.loads(line)
                row['id'] = ids.get(row['id'], row['id'])
                # Relay and data-centre probes are not graded; contested addresses count for no one.
                if dataset.ungraded(dataset.by_stable_id().get(row['id'])) or row['id'] in contested:
                    continue
                if row['service'] in summary['services'] and row['id'] not in stale:
                    by_service.setdefault(row['service'], []).append(row)
        # Every service is counted on the same addresses as the other services of its run: those every one of them was
        # asked about. A service kept from an earlier run (bench.latest tags its answers with that run) was asked about
        # that run's draw of the dataset; cutting everyone down to the overlap of two draws left 206 of 829 addresses
        # on 6 December 2026, when two services were down in the newest run.
        runs = {}
        for sid, rows in by_service.items():
            runs.setdefault(rows[0].get('run'), []).append(sid)
        shared = {run: set.intersection(*({r['id'] for r in by_service[sid]} for sid in sids)) for run, sids in runs.items()}
        # The table's address count: that of the run most services come from, normally the newest.
        summary['shared'] = len(shared[max(runs, key=lambda run: len(runs[run]))]) if runs else 0
        for sid, rows in by_service.items():
            rows = [r for r in rows if r['id'] in shared[rows[0].get('run')]]
            # Only the counts change; who the service is, how it was asked and its answer times stay as recorded.
            bad = [r for r in rows if r['label'] != 'non_vpn']
            good = [r for r in rows if r['label'] == 'non_vpn']
            entry = dict(summary['services'][sid], subjects=len(rows), answered=sum('verdict' in r for r in rows),
                         bad=len(bad), caught=sum(r.get('verdict') == 'positive' for r in bad),
                         good=len(good), refused=sum(r.get('verdict') == 'positive' for r in good))
            entry.update(caught_ci=wilson(entry['caught'], entry['bad']), refused_ci=wilson(entry['refused'], entry['good']))
            entry.update(score=score(entry), score_range=score_range(entry))
            summary['services'][sid] = entry
    summary['stale'] = stale_counts(stale)
    return summary


def measured_dates(ms):
    """The days the shown results were measured, first run start to last run end: "7 October 2026",
    "6–7 October 2026", "30 September – 2 October 2026"."""
    import datetime
    days = []
    for m in ms:
        started = (m.get('environment') or {}).get('started')
        if not started:
            continue
        start = datetime.datetime.fromisoformat(started)
        days += [start.date(), (start + datetime.timedelta(seconds=m.get('duration_s') or 0)).date()]
    if not days:
        return ''
    first, last = min(days), max(days)
    if first == last:
        return f'{first.day} {first:%B %Y}'
    if (first.year, first.month) == (last.year, last.month):
        return f'{first.day}–{last.day} {last:%B %Y}'
    if first.year == last.year:
        return f'{first.day} {first:%B} – {last.day} {last:%B %Y}'
    return f'{first.day} {first:%B %Y} – {last.day} {last:%B %Y}'


def short_date(iso):
    import datetime
    try:
        day = datetime.date.fromisoformat(iso[:10])
    except ValueError:
        return iso
    return f'{day.day} {day:%b}'


def manifests(dirs):
    out = []
    for d in dirs:
        path = os.path.join(d, 'manifest.json')
        if os.path.exists(path):
            out.append(json.load(open(path)))
    return out


# ------------------------------------------------------------------ drawing
def fmt_ms(v):
    if v is None:
        return '–'
    if v >= 29000:
        return '30 s'
    if v >= 1000:
        return f'{v / 1000:.1f} s'.replace('.0 s', ' s')
    if v < 0.1:
        return '< 0.1 ms'
    # One decimal under 10 ms: a repeat join of 2.0 ms against 1.6 ms must not both read "2 ms".
    return f'{v:.1f} ms' if v < 10 else f'{v:.0f} ms'


def num(v):
    return '–' if v is None else f'{v:,.0f}'


MARK = {True: '<span class="ok" aria-label="pass"></span>', False: '<span class="bad" aria-label="fail"></span>', None: '<span class="na">–</span>'}


def best(values, low=True, shown=None):
    """The keys with the best value. With `shown` (the cell format), every key whose cell reads like the best one
    counts, so two cells that show the same number never differ in accent."""
    vals = [v for v in values.values() if v is not None]
    if not vals:
        return set()
    target = min(vals) if low else max(vals)
    if shown:
        return {k for k, v in values.items() if v is not None and shown(v) == shown(target)}
    return {k for k, v in values.items() if v == target}


def css(theme):
    font = lambda name: base64.b64encode(open(os.path.join(ASSETS, 'fonts', name), 'rb').read()).decode()
    dark = dict(page='#000', surface='#0a0a0a', subtle='#161616', line='#1f1f1f', strong='#2e2e2e', fg='#ededed', fg2='#a1a1a1',
                fg3='#8f8f8f', accent='#10b981', accent_text='#34d399', soft='rgb(16 185 129 / 0.12)', bar='#3a3a3a', danger='#ff6369',
                danger_soft='rgb(255 99 105 / 0.12)', glow='rgb(16 185 129 / 0.08)')
    light = dict(page='#fafafa', surface='#fff', subtle='#f2f2f2', line='#ebebeb', strong='#d9d9d9', fg='#171717', fg2='#4d4d4d',
                 fg3='#6b6b6b', accent='#059669', accent_text='#047857', soft='rgb(5 150 105 / 0.10)', bar='#d4d4d4', danger='#c4232b',
                 danger_soft='rgb(196 35 43 / 0.08)', glow='rgb(5 150 105 / 0.05)')
    t = dark if theme == 'dark' else light
    return f'''
@font-face {{ font-family: Geist; src: url(data:font/woff2;base64,{font('geist.woff2')}) format("woff2"); font-weight: 100 900; }}
@font-face {{ font-family: "Geist Mono"; src: url(data:font/woff2;base64,{font('geist-mono.woff2')}) format("woff2"); font-weight: 100 900; }}
:root {{ --page:{t['page']}; --surface:{t['surface']}; --subtle:{t['subtle']}; --line:{t['line']}; --line-strong:{t['strong']};
  --fg:{t['fg']}; --fg-2:{t['fg2']}; --fg-3:{t['fg3']}; --accent:{t['accent']}; --accent-text:{t['accent_text']}; --accent-soft:{t['soft']};
  --bar:{t['bar']}; --danger:{t['danger']}; --danger-soft:{t['danger_soft']}; --glow:{t['glow']}; }}
* {{ box-sizing: border-box; margin: 0; padding: 0; }}
html, body {{ width: {WIDTH}px; background: var(--page); color: var(--fg); overflow: hidden; font-family: Geist, system-ui, sans-serif;
  -webkit-font-smoothing: antialiased; font-variant-numeric: tabular-nums; }}
body {{ position: relative; padding: 44px 56px 0; }}
.glow {{ position: absolute; width: 1100px; height: 700px; right: -300px; top: -260px; pointer-events: none;
  background: radial-gradient(closest-side, var(--glow), transparent); }}
.mono {{ font-family: "Geist Mono", ui-monospace, monospace; }}
header {{ position: relative; height: 236px; }}
.top {{ display: flex; justify-content: space-between; align-items: center; height: 34px; }}
.word {{ display: flex; align-items: center; gap: 10px; font-size: 17px; color: var(--fg-2); letter-spacing: -0.01em; }}
.word i {{ width: 18px; height: 18px; border-radius: 5px; border: 1.5px solid var(--fg-3); position: relative; }}
.word i::after {{ content: ""; position: absolute; left: 3px; right: 3px; bottom: 3px; height: 4px; border-radius: 1px; background: var(--accent); }}
.pill {{ height: 32px; padding: 0 14px; display: inline-flex; align-items: center; gap: 8px; border: 1px solid var(--line-strong);
  border-radius: 999px; color: var(--fg-2); font-size: 14px; background: var(--surface); white-space: nowrap; }}
.pill b {{ color: var(--fg); font-weight: 500; }}
.pill .dot {{ width: 7px; height: 7px; border-radius: 99px; background: var(--accent); }}
h1 {{ margin-top: 30px; font-size: 58px; line-height: 1.02; font-weight: 600; letter-spacing: -0.04em; white-space: nowrap; }}
.sub {{ margin-top: 14px; font-size: 18px; color: var(--fg-2); white-space: nowrap; }}
.legend {{ margin-top: 20px; display: flex; gap: 8px; }}
.legend span {{ height: 28px; padding: 0 12px; display: inline-flex; align-items: center; border: 1px solid var(--line);
  border-radius: 999px; font-size: 13.5px; color: var(--fg-2); background: var(--surface); white-space: nowrap; }}
.row2 {{ display: grid; gap: 16px; margin-top: 16px; }}
.card {{ background: var(--surface); border: 1px solid var(--line); border-radius: 14px; padding: 20px 24px; overflow: hidden; }}
.card h2 {{ font-size: 16.5px; font-weight: 500; letter-spacing: -0.01em; white-space: nowrap; display: flex; align-items: baseline; gap: 10px; }}
.card h2 small {{ font-size: 12px; color: var(--fg-3); font-weight: 400; text-transform: uppercase; letter-spacing: 0.06em; }}
.hint {{ margin-top: 4px; font-size: 13.5px; color: var(--fg-3); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }}
.bars {{ margin-top: 18px; display: grid; gap: 12px; }}
.bar-row {{ display: grid; grid-template-columns: 210px 1fr 200px; align-items: center; gap: 16px; height: 34px; }}
.bar-row .name {{ font-size: 15px; color: var(--fg-2); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }}
.track {{ height: 26px; position: relative; background: var(--subtle); border-radius: 6px; }}
.fill {{ position: absolute; left: 0; top: 0; bottom: 0; border-radius: 6px; background: var(--bar); min-width: 4px; }}
.bar-row.best .fill {{ background: var(--accent); }}
.bar-row.ref .fill {{ background: transparent; border: 1.5px dashed var(--line-strong); }}
.bar-row.ref .name {{ color: var(--fg-3); }}
.val {{ text-align: right; font-size: 18px; font-weight: 500; color: var(--fg); white-space: nowrap; }}
.val small {{ display: block; font-size: 12.5px; font-weight: 400; color: var(--fg-3); margin-top: 1px; }}
.bar-row.best .val {{ color: var(--accent-text); }}
.bars.wide .bar-row {{ grid-template-columns: 210px 1fr 330px; height: 44px; }}
table {{ width: 100%; border-collapse: collapse; margin-top: 14px; table-layout: fixed; }}
th {{ height: 58px; font-size: 13px; font-weight: 500; color: var(--fg-2); text-align: right; padding: 0 0 8px 8px; white-space: normal; overflow: hidden; line-height: 1.3; vertical-align: bottom; }}
th span {{ color: var(--fg-3); font-weight: 400; font-size: 12px; }}
th:first-child, td:first-child {{ text-align: left; }}
td {{ height: 36px; border-top: 1px solid var(--line); font-size: 14.5px; text-align: right; color: var(--fg-2); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }}
td:first-child {{ color: var(--fg); }}
td.best {{ color: var(--accent-text); font-weight: 500; }}
td.group {{ height: 30px; font-size: 11.5px; color: var(--fg-3); text-transform: uppercase; letter-spacing: 0.07em; border-top: none; padding-top: 8px; }}
tr.total td {{ border-top: 1px solid var(--line-strong); font-weight: 500; color: var(--fg); }}
tr.total td.best {{ color: var(--accent-text); }}
.cell {{ display: inline-flex; align-items: center; gap: 8px; justify-content: flex-end; }}
.mini {{ width: 46px; height: 5px; border-radius: 3px; background: var(--subtle); position: relative; display: inline-block; }}
.mini b {{ position: absolute; left: 0; top: 0; bottom: 0; border-radius: 3px; background: var(--bar); }}
td.best .mini b {{ background: var(--accent); }}
.ok, .bad {{ display: inline-block; width: 20px; height: 20px; border-radius: 99px; position: relative; vertical-align: middle; }}
.ok {{ background: var(--accent-soft); }}
.ok::after {{ content: ""; position: absolute; left: 7px; top: 4px; width: 5px; height: 9px; border: solid var(--accent-text); border-width: 0 2px 2px 0; transform: rotate(45deg); }}
.bad {{ background: var(--danger-soft); }}
.bad::before, .bad::after {{ content: ""; position: absolute; left: 9px; top: 5px; width: 2px; height: 10px; background: var(--danger); border-radius: 1px; }}
.bad::before {{ transform: rotate(45deg); }} .bad::after {{ transform: rotate(-45deg); }}
.na {{ color: var(--fg-3); }}
.frac {{ font-size: 12px; color: var(--fg-3); margin-left: 6px; }}
footer {{ position: relative; margin-top: 18px; height: 76px; padding-top: 14px; border-top: 1px solid var(--line); display: flex;
  justify-content: space-between; gap: 32px; font-size: 12.5px; color: var(--fg-3); line-height: 1.55; }}
footer b {{ color: var(--fg-2); font-weight: 500; }}
'''


def bar_card(title, hint, rows, low=True, cap=None, tag='', eligible=None, wide=False):
    """rows: (key, name, value, label, note, ref). `eligible`: only these keys can be marked best."""
    values = {k: v for k, _, v, _, _, ref in rows if not ref and (eligible is None or k in eligible)}
    winners = best(values, low)
    top = max([v for _, _, v, _, _, _ in rows if v is not None] or [1])
    top = min(top, cap) if cap else top
    out = [f'<section class="card"><h2>{esc(title)}{f"<small>{esc(tag)}</small>" if tag else ""}</h2><p class="hint">{esc(hint)}</p><div class="bars{" wide" if wide else ""}">']
    for k, name, v, label, note, ref in rows:
        width = 0 if v is None else max(0.4, 100 * min(v, top) / top)
        cls = 'ref' if ref else 'best' if k in winners else ''
        out.append(f'<div class="bar-row {cls}"><span class="name">{esc(name)}</span><span class="track"><span class="fill" style="width:{width:.2f}%"></span></span>'
                   f'<span class="val">{esc(label)}{f"<small>{esc(note)}</small>" if note else ""}</span></div>')
    out.append('</div></section>')
    return ''.join(out), (76 + 56 * len(rows)) if wide else (72 + 46 * len(rows))


def table_card(title, hint, head, body, widths=None, tag=''):
    cols = ''.join(f'<col style="width:{w}">' for w in (widths or []))
    rows_html, height = [], 0
    for row in body:
        cls, cells = row
        rows_html.append(f'<tr class="{cls}">' + ''.join(cells) + '</tr>')
        height += 30 if cls == 'groupr' else 37
    html_ = (f'<section class="card"><h2>{esc(title)}{f"<small>{esc(tag)}</small>" if tag else ""}</h2><p class="hint">{esc(hint)}</p>'
             f'<table><colgroup>{cols}</colgroup><thead><tr>' + ''.join(f'<th>{header(h)}</th>' for h in head) + '</tr></thead><tbody>'
             + ''.join(rows_html) + '</tbody></table></section>')
    return html_, 40 + 22 + 14 + 58 + height + 4


def header(text):
    """Product names over two lines: name, then version."""
    head, _, tail = text.rpartition(' ')
    if head and tail[:1].isdigit():
        return f'{esc(head)}<br><span>{esc(tail)}</span>'
    return esc(text) + '<br><span>&nbsp;</span>' if text else ''



def td(text, cls=''):
    return f'<td class="{cls}">{text}</td>'


def build(dirs, labels=None, theme='dark', title=None, all_versions=False):
    """`dirs`: result folders, or {family: folders} so each family comes from its own runs (bench.latest)."""
    labels = labels or {}
    of = (lambda family: dirs.get(family, [])) if isinstance(dirs, dict) else (lambda family: dirs)
    perf, det, fail = performance(of('performance')), detection(of('detection')), failure(of('failure'))
    det_best = detection(of('detection-optimal'), profile='optimal') if isinstance(dirs, dict) else None
    func, red, prov = functional(of('functional')), redis(of('redis')), providers(of('providers'))
    load = ramps(of('ramp'))
    if isinstance(dirs, dict):
        dirs = sorted({d for folders in dirs.values() for d in folders})
    ids = set()
    for platform in perf.values():
        ids |= set(platform)
    ids |= set(det['products']) if det else set()
    ids |= set(det_best['products']) if det_best else set()
    ids |= set(fail) | set(func) | set(red) | {pid for pid in load if not adapter_of(pid).get('pre_release')}
    if not all_versions:
        # Each family shows the newest version it has a result for; another family may still show an older one.
        perf = {pl: newest_of(d) for pl, d in perf.items()}
        fail, func, red, load = newest_of(fail), newest_of(func), newest_of(red), newest_of(load)
        for d in (det, det_best):
            if d:
                d['products'] = newest_only(d['products'])
        ids = set().union(*(set(p) for p in perf.values()), set(det['products']) if det else set(),
                          set(det_best['products']) if det_best else set(), fail, func, red,
                          {pid for pid in load if not adapter_of(pid).get('pre_release')})
    ids.discard('none')
    products = sorted(ids, key=lambda p: PRODUCT_ORDER.index(p) if p in PRODUCT_ORDER else 99)
    names = product_names(products, labels)
    # One entry per plugin for the legend and the count: its newest version shown anywhere.
    plugins = products if all_versions else newest_only(products)
    ms = manifests(dirs)
    date = measured_dates(ms)
    rounds = max([e['rounds'] for p in perf.values() for e in p.values()] or [0])
    sections, height = [], 236 if products else 190

    def place(cards, columns):
        nonlocal height
        if not cards:
            return
        h = max(c[1] for c in cards)
        sections.append(f'<div class="row2" style="grid-template-columns:{columns};height:{h}px">' +
                        ''.join(c[0].replace('<section class="card">', f'<section class="card" style="height:{h}px">', 1) for c in cards) + '</div>')
        height += 16 + h

    # Speed
    platform = 'velocity' if 'velocity' in perf else next(iter(perf), None)
    if platform:
        p = perf[platform]
        rows = []
        # Under load, the question is whether every player still gets checked. Checked: a detection service was asked
        # about the player, or the plugin refused them from its own list or cache; the rest got in unchecked.
        for pid in products:
            e = p.get(pid)
            if not e or e['burst_p95'] is None:
                continue
            if after_join(pid):
                rows.append((pid, names[pid], None, 'after join', 'lets everyone in, kicks later', False))
                continue
            checked, n = e['checked'] or 0, e['subjects'] or 0
            note = f'decided within {fmt_ms(e["burst_p95"])}' + (f' · {num(n - checked)} unchecked' if n - checked > 0 else '')
            if e.get('cut_off'):
                note += f' · {num(e["cut_off"])} cut off'
            if e.get('profile') and e['profile'] == adapter_of(pid).get('load_profile'):
                note += f' · {adapter_of(pid)["load_note"]}'
            rows.append((pid, names[pid], checked, f'{num(checked)} of {num(n)}', note, False))
        cut = any(p[k].get('cut_off') for k, *_ in rows if k in p)
        card_a = bar_card('Stress test: 1,000 players join in 20 seconds', 'Players checked, by a detection service or the plugin\'s own list. Unchecked players got in without an answer or were cut off. Higher is better.'
                          + (' Cut off: closed by the proxy after 30 s.' if cut else ''),
                          rows, low=False, wide=True, tag=platform.capitalize() + (f' · median of {rounds} rounds' if rounds > 1 else ''))
        metrics = [('Single join, p95', 'cold_p95', fmt_ms, True), ('Repeat join, p50', 'warm_p50', fmt_ms, True),
                   ('Lookups, 100 same-IP joins', 'stampede', num, True), ('Players checked in the stress test', 'checked', num, False),
                   ('Start-up', 'start', lambda v: '–' if v is None else f'{v:.1f} s', True)]
        cols = [pid for pid in products if pid in p]
        body = []
        timed = ('cold_p95', 'warm_p50')
        for label, key, f, low in metrics:
            vals = {pid: p[pid][key] for pid in cols}
            if all(v is None for v in vals.values()):
                continue
            hide = {pid for pid in cols if key in timed and after_join(pid)}
            w = best({pid: v for pid, v in vals.items() if pid not in hide}, low, f)
            body.append(('', [td(esc(label))] + [td(AFTER if pid in hide else f(vals[pid]), 'best' if pid in w else '') for pid in cols]))
        card_b = table_card('Everyday joins', 'Same simulated services, same delays and free-tier limits for every plugin.',
                            [''] + [names[pid] for pid in cols], body, ['30%'] + [f'{70 / max(1, len(cols)):.2f}%'] * len(cols))
        # Side by side up to four plugins; with more, the table's columns get too narrow for the names.
        if len(cols) <= 4:
            place([card_a, card_b], '1fr 1fr')
        else:
            place([card_a], '1fr')
            place([card_b], '1fr')

    # Load limit: rising join rates until a plugin stops working (bench.heavy.ramp).
    if load:
        base = (load.get('none') or {}).get('capacity_per_s')
        r = load.get('none') or next(iter(load.values()))
        shown = sorted([pid for pid in load if pid in products or (pid != 'none' and adapter_of(pid).get('pre_release'))],
                       key=lambda pid: PRODUCT_ORDER.index(pid) if pid in PRODUCT_ORDER else 99)
        extra = product_names([pid for pid in shown if pid not in names], labels)
        rows = []
        for pid in shown:
            r = load[pid]
            steps = sorted(r.get('steps') or [], key=lambda st: st['rate'])
            cap, broke = r.get('capacity_per_s'), r.get('breaking_per_s')
            first_bad = next((st for st in steps if st.get('failures')), None)
            beyond = base is not None and broke is not None and broke > base
            name = names.get(pid) or extra[pid]
            # A plugin that checks after the join: its login time is no decision time, but whether a player was
            # checked still counts.
            late = ' · checks after the join' if after_join(pid) else ''
            # A documented setting changed for the performance family (adapter load_profile) is named next to the result.
            changed = adapter_of(pid).get('load_note') if r.get('profile') and r['profile'] == adapter_of(pid).get('load_profile') else None
            tail = ''.join(f' · {x}' for x in (changed,) if x) + late
            if cap is None:
                low = r.get('below_lowest_per_s') or (steps[0]['rate'] if steps else None)
                note = f'at {low}/s: {ramp_reason(first_bad)}' if first_bad else ''
                rows.append((pid, name, 0, f'< {low}/s' if low else '–', note + tail, False))
            elif (r.get('harness_limited') and broke is None) or beyond:
                rows.append((pid, name, cap, f'≥ {cap}/s', 'no limit below what the test machine sends' + tail, False))
            else:
                note = f'breaks at {broke}/s: {ramp_reason(next(st for st in steps if st["rate"] == broke))}' if broke else ''
                rows.append((pid, name, cap, f'{cap}/s', note + tail, False))
        if base:
            rows.append(('none', 'Test machine without a plugin', base, f'{base}/s', 'the most joins a second this runner sends', True))
        hint = (f'Rising join rates, {r.get("step_s", 10):g} s each, fresh players, {r.get("rest_s", 60):g} s rest; then halving to within '
                f'{r.get("resolution", 5)}/s. A rate works when 99 % get a decision, 99 % are checked and p95 stays under 5 s. Higher is better.')
        place([bar_card('Load limit: joins a second until checks fail', hint, rows, low=False, wide=True, tag='Velocity · 1 round')], '1fr')

    # Detection: as shipped without keys, then (when measured) each plugin's best configuration with free keys.
    for det, det_title in ((det, 'Detection and false positives'), (det_best, 'Detection, best configuration with free keys')):
        if det and det['cohorts']:
            cols = [pid for pid in det['products'] if pid in products]
            body, totals, rates = [], {}, {}
            # Fewest refused only counts for plugins that also block: one that blocks almost nothing refuses nobody
            # (as in the services table).
            catch_n = sum(det['cohorts'][cid]['n'] for cid, _ in CATCH if cid in det['cohorts'])
            caught = {pid: sum(det['cohorts'][cid]['blocked'][pid] for cid, _ in CATCH if cid in det['cohorts']) for pid in cols}
            blockers = {pid for pid in cols if caught[pid] >= catch_n / 2}
            for group, cohorts, low in (('Should be blocked', CATCH, False), ('Should get in', SPARE, True)):
                only = (lambda d: {k: v for k, v in d.items() if k in blockers}) if low else (lambda d: d)
                present = [(cid, label) for cid, label in cohorts if cid in det['cohorts']]
                if not present:
                    continue
                body.append(('groupr', [f'<td class="group" colspan="{1 + len(cols)}">{group}{" · higher is better" if not low else " · fewer refused is better"}</td>']))
                for cid, label in present:
                    c = det['cohorts'][cid]
                    w = best(only(c['blocked']), low)
                    cells = [td(f'{esc(label)}<span class="frac">{c["n"]}</span>')]
                    for pid in cols:
                        k = c['blocked'][pid]
                        share = k / c['n'] if c['n'] else 0
                        cells.append(td(f'<span class="cell">{k}<span class="mini"><b style="width:{100 * share:.1f}%"></b></span></span>', 'best' if pid in w else ''))
                    body.append(('', cells))
                n = sum(det['cohorts'][cid]['n'] for cid, _ in present)
                tot = {pid: sum(det['cohorts'][cid]['blocked'][pid] for cid, _ in present) for pid in cols}
                w = best(only(tot), low)
                body.append(('total', [td(('Blocked' if not low else 'Refused') + f' of {n}')] + [td(str(tot[pid]), 'best' if pid in w else '') for pid in cols]))
                rates[low] = (n, tot, only)
            # True-flag rate: share of the addresses that should be blocked and were. False-flag rate: share of the home and
            # mobile players refused. Same accent rules as the totals above.
            if len(rates) == 2:
                pct = lambda v: f'{100 * v:.1f} %'
                body.append(('groupr', [f'<td class="group" colspan="{1 + len(cols)}">Rates</td>']))
                for low, label in ((False, 'True flags · bad addresses blocked'), (True, 'False flags · good players refused')):
                    n, tot, only = rates[low]
                    share = {pid: tot[pid] / n if n else None for pid in cols}
                    w = best(only(share), low, pct)
                    body.append(('', [td(label)] + [td('–' if share[pid] is None else pct(share[pid]), 'best' if pid in w else '') for pid in cols]))
            # Volunteers' probes that leave through a privacy relay or a data centre: whether to let them in is policy.
            loose = [(cid, label) for cid, label in UNGRADED if cid in det['cohorts']]
            if loose:
                body.append(('groupr', [f'<td class="group" colspan="{1 + len(cols)}">Not graded · blocking these is a policy choice</td>']))
                for cid, label in loose:
                    c = det['cohorts'][cid]
                    body.append(('', [td(f'{esc(label)}<span class="frac">{c["n"]}</span>')] +
                                 [td(f'{c["blocked"][pid]} blocked') for pid in cols]))
            profile = {'enforce': 'as shipped, no API keys', 'proxycheck_key': 'same free ProxyCheck key for every plugin',
                       'free_keys': 'free keys', 'optimal': "each plugin's best configuration, free keys included"}.get(det['profile'], det['profile'])
            bare = [pid for pid in cols if pid in det.get('unnormalized', set())]
            if bare and det['profile'] == 'enforce':
                who = ', '.join(names[pid] for pid in bare)
                body.append(('', [f'<td colspan="{1 + len(cols)}" class="na" style="white-space:normal;font-size:12.5px;height:44px">'
                                  f'{esc(who)} ask{"s" if len(bare) == 1 else ""} ProxyCheck without a key, as shipped. ProxyCheck answers '
                                  '100 such lookups a day per server; each plugin ran on a server of its own, and after its 100 '
                                  'ProxyCheck answered it no more, as on a busy real server.</td>']))
            gone = stale_note(det.get('stale') or {})
            if gone:
                body.append(('', [f'<td colspan="{1 + len(cols)}" class="na" style="white-space:normal;font-size:12.5px;height:44px">'
                                  f'Not counted: {gone} of the dataset that had left the Tor exit list or the proxy list by the start of '
                                  'a run shown here. Flagging them is neither right nor wrong any more.</td>']))
            if det.get('contested'):
                n = det['contested']
                body.append(('', [f'<td colspan="{1 + len(cols)}" class="na" style="white-space:normal;font-size:12.5px;height:44px">'
                                  f'Not counted: {n} contested address{"es" if n != 1 else ""} whose label was shown not to hold when measured '
                                  '(datasets/contested.json, with the evidence).</td>']))
            late = [pid for pid in cols if after_join(pid)]
            if late:
                who = ', '.join(names[pid].split('\n')[0] for pid in late)
                body.append(('', [f'<td colspan="{1 + len(cols)}" class="na" style="white-space:normal;font-size:12.5px;height:44px">'
                                  f'{esc(who)} lets every player in and checks afterwards: its blocks are kicks of a player who is already on '
                                  'the server. Its join times are therefore shown as "after join".</td>']))
            place([table_card(det_title, f'{num(det["subjects"])} real addresses, {profile}. Each number: addresses blocked.',
                              [''] + [names[pid] for pid in cols], body, ['28%'] + [f'{72 / max(1, len(cols)):.2f}%'] * len(cols))], '1fr')

    # Reliability, Redis
    cards = []
    if fail:
        cols = [pid for pid in products if pid in fail]
        body = []
        for fid, label in FAULTS:
            if not any(fid in fail[pid] for pid in cols):
                continue
            body.append(('', [td(esc(label))] + [td(MARK[fail[pid][fid]['ok']] if fid in fail[pid] else MARK[None]) for pid in cols]))
        home = {pid: (fail[pid].get('timeout') or {}).get('home_ms') for pid in cols}
        if any(v is not None for v in home.values()):
            # Fastest home login only among plugins that still refuse VPN and Tor during the timeout: letting
            # everyone in at once is quick, not good.
            w = best({pid: v for pid, v in home.items() if (fail[pid].get('timeout') or {}).get('ok') and not after_join(pid)}, True, fmt_ms)
            body.append(('total', [td('Home login while timing out')] +
                         [td(AFTER if after_join(pid) else fmt_ms(home[pid]), 'best' if pid in w else '') for pid in cols]))
        cards.append(table_card('When detection services fail', 'VPN and Tor still refused while every service fails this way.',
                                [''] + [names[pid] for pid in cols], body, ['34%'] + [f'{66 / max(1, len(cols)):.2f}%'] * len(cols)))
    if red:
        # Plugins the Redis run did not cover show as not measured, under the version shown in this family if any.
        cols = [next((q for q in products if q in red and project_of(q) == project_of(pid)), pid) for pid in plugins]
        red = {pid: red.get(pid, {}) for pid in cols}
        body = []
        for sid, label in REDIS_STEPS:
            if not any(red[pid] and sid in red[pid] for pid in cols):
                continue
            body.append(('', [td(esc(label))] + [td(MARK[red[pid][sid]] if red[pid] and sid in red[pid] else
                                                   ('<span class="na">no Redis</span>' if red[pid] is None else MARK[None])) for pid in cols]))
        if body:
            body.append(('', [td('<span class="na">– not measured in this run</span>')] + [td('') for _ in cols]))
        cards.append(table_card('Redis outage', 'Correct decisions in under 10 s while the shared cache is down.',
                                [''] + [names[pid] for pid in cols], body, ['28%'] + [f'{72 / max(1, len(cols)):.2f}%'] * len(cols)))
    # Side by side up to four plugins; with more, the columns get too narrow for the names, so each card takes a row.
    if len(plugins) <= 4:
        place(cards, ' '.join(['1fr'] * len(cards)))
    else:
        for card in cards:
            place([card], '1fr')

    # Platforms and release quality
    if func:
        cols = [pid for pid in products if pid in func]
        body = []
        for key, label in PLATFORMS:
            if not any(key in (func[pid].get('platform') or {}) for pid in cols):
                continue
            body.append(('', [td(label)] + [td(MARK[(func[pid].get('platform') or {}).get(key)]) for pid in cols]))
        for family, label in (('clean-install', 'Installs cleanly'), ('out-of-box', 'Blocks VPN and Tor out of the box'),
                              ('upgrade', 'Upgrade keeps the operator\'s settings'),
                              ('invalid-reload', 'Broken config reload stays protected'), ('secrets', 'API keys never leak')):
            if not any(family in func[pid] for pid in cols):
                continue
            cells = [td(label)]
            for pid in cols:
                results = [r for r in func[pid].get(family, []) if r is not None]
                if not results:
                    cells.append(td(MARK[None]))
                else:
                    good = sum(results)
                    cells.append(td(f'{MARK[good == len(results)]}<span class="frac">{good}/{len(results)}</span>'))
            body.append(('', cells))
        place([table_card('Platforms and release quality', 'Fixed VPN, Tor, home and mobile joins on every platform; counts are platforms passed.',
                          [''] + [names[pid] for pid in cols], body, ['28%'] + [f'{72 / max(1, len(cols)):.2f}%'] * len(cols))], '1fr')

    # Detection services on their own
    if prov:
        from .score import REFUSAL_WEIGHT, rank_key, score, unavailable
        services = sorted(prov['services'].items(), key=lambda x: rank_key(x[1]))
        # The benchmark author's own service is shown apart and not ranked: its lists come from the sources that label
        # the dataset, so its numbers show coverage, not detection. It takes no accent and no place in the order.
        own = [(s, v) for s, v in services if v.get('own')]
        services = [(s, v) for s, v in services if not v.get('own')]
        down = {s for s, v in services + own if unavailable(v)}
        scores = {s: None if s in down else score(v) for s, v in services}
        caught = {s: v['caught'] / v['bad'] if v['bad'] and s not in down else None for s, v in services}
        # Fewest refusals only counts for services that also catch: a service that flags nothing refuses nobody.
        refused = {s: v['refused'] / v['good'] if v['good'] else None for s, v in services if v['bad'] and v['caught'] >= v['bad'] / 2}
        # Fastest, and access without a quota, among the same services: a local list answers in microseconds, with no
        # request leaving the server and no daily limit.
        useful = {s for s, v in services if v['bad'] and v['caught'] >= v['bad'] / 2 and s not in down}
        speed = {s: v['ms_p50'] for s, v in services if s in useful}
        wc, wr, ws = best(caught, False), best(refused, True), best(speed, True, fmt_ms)
        wa = {s for s, v in services if s in useful and v.get('local')}
        ws_ = best(scores, False)
        # True-flag rate: share of the VPN, Tor and proxy addresses answered positive; false-flag rate: share of the home
        # and mobile addresses answered positive.
        rate = lambda k, n, gone: '–' if gone or not n else f'{100 * k / n:.1f} %'
        tags = lambda s, v: ''.join(f' <span class="frac">{t}</span>' for t in (
            'see note' if v.get('own') else '', f'earlier run, {short_date(v["from_date"])}' if v.get('from_date') else '') if t)
        row = lambda s, v, ranked: ('', [td(esc(v['name']) + tags(s, v)),
                      td('<span class="na">unavailable</span>' if s in down else f'{scores[s]:.1f}' if ranked else '<span class="na">not ranked</span>',
                         'best' if s in ws_ else ''), td(f'{v["caught"]}/{v["bad"]}', 'best' if s in wc else ''),
                      td(rate(v['caught'], v['bad'], s in down or not v['answered']), 'best' if s in wc else ''),
                      td(f'{v["refused"]}/{v["good"]}', 'best' if s in wr else ''),
                      td(rate(v['refused'], v['good'], s in down or not v['answered']), 'best' if s in wr else ''), td(f'{v["answered"]}/{v["subjects"]}'),
                      td(fmt_ms(v['ms_p50']), 'best' if s in ws else ''),
                      td('local lists, no quota' if v.get('local') else 'key' if v['keyed'] else 'keyless', 'best' if s in wa else '')])
        # The ranked services, then the own service under its own heading.
        body = [row(s, v, True) for s, v in services]
        if own:
            body.append(('groupr', ['<td class="group" colspan="9">Not ranked · the benchmark author\'s own service</td>']))
            body += [row(s, v, False) for s, v in own]
        gone = stale_note(prov.get('stale') or {})
        if gone:
            body.append(('', [f'<td colspan="9" class="na" style="white-space:normal;font-size:12.5px;height:44px">Not counted: {gone} '
                              'of the dataset that had left the Tor exit list or the proxy list by the start of a run shown here.</td>']))
        if any(v.get('from_date') for _, v in services + own):
            body.append(('', [f'<td colspan="9" class="na" style="white-space:normal;font-size:12.5px;height:44px">Earlier run: a service that was down in, '
                              'or not part of, the newest run keeps its earlier result, counted on the addresses of that run.</td>']))
        if own:
            body.append(('', [f'<td colspan="9" class="na" style="white-space:normal;font-size:12.5px;height:44px">Own: Connection Guard Intel is the '
                              'benchmark author\'s project and not ranked. Its VPN, Tor and proxy lists come from the same sources that label those '
                              'addresses (proxies: monosans and proxifly, since 27 November 2026), so its numbers show coverage, not detection.</td>']))
        place([table_card('Detection services on their own', f'Score = 100 × (share caught − {REFUSAL_WEIGHT} × share refused) − 5 per second of median time. '
                          'Each service at its own quota; hosting alone is not a hit. Flag rates of all addresses; unanswered counts as not flagged.',
                          ['Service', 'Score', 'VPN, Tor, proxies caught', 'True flags', 'Home and mobile refused', 'False flags', 'Answered',
                           'Median time', 'Access'],
                          body, ['19%', '7%', '13%', '8%', '13%', '8%', '10%', '10%', '12%'], tag=f'{prov.get("shared") or max((v["bad"] + v["good"] for v in prov["services"].values()), default=prov["meta"]["subjects"])} addresses')], '1fr')

    runs = ', '.join(sorted({str(m.get('run_id', '')).split('-')[0] for m in ms}))
    commits = sorted({(m['environment'].get('bench_commit') or '')[:7] for m in ms if m.get('environment')} - {''})
    status = 'Published run' if rounds >= 3 else 'Run'
    head = f'''<header><div class="top"><span class="word mono"><i></i>mc-antivpn-bench</span>
<span class="pill"><span class="dot"></span><b>{status}</b> · {esc(date)}{f" · {esc(platform.capitalize())}" if platform else ""}</span></div>
<h1>{esc(title or ('Anti-VPN plugins, measured.' if products else 'Detection services, measured.'))}</h1>
<p class="sub">{f"{len(plugins)} unmodified plugins on the same server, with the same players and the same simulated detection services." if products else "Detection services measured directly, without any plugin."}</p>
<div class="legend">{''.join(f'<span>{esc(names[p])}</span>' for p in plugins)}</div></header>'''.replace('<header>', '<header>' if products else '<header style="height:190px">')
    foot = f'''<footer><span><b>Method, raw data and every log:</b> github.com/gerolndnr/mc-antivpn-bench · runs {esc(runs)}{f" · commit {esc(', '.join(commits))}" if commits else ""}<br>
The accent marks the best value in each row. Results describe this setup and dataset, not every server.</span>
<span style="text-align:right">Conflict of interest: maintained by the author of Connection Guard.<br>Other plugin authors can contest adapters and results (METHODOLOGY 10).</span></footer>'''
    height += 18 + 76 + 40
    page = (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>mc-antivpn-bench overview</title><style>{css(theme)}'
            f'html, body {{ height: {height}px; }}</style></head><body><div class="glow"></div>{head}{"".join(sections)}{foot}'
            f'<script>document.fonts.ready.then(() => document.body.dataset.ready = "1")</script></body></html>')
    return page, height


# ------------------------------------------------------------------ Markdown
class _Node:
    def __init__(self, tag, attrs, parent=None):
        self.tag, self.attrs, self.parent, self.children = tag, dict(attrs), parent, []

    def cls(self):
        return (self.attrs.get('class') or '').split()

    def find(self, test):
        out = []
        for child in self.children:
            if isinstance(child, _Node):
                if test(child):
                    out.append(child)
                out += child.find(test)
        return out

    def text(self, skip=('track', 'fill', 'mini')):
        parts = []
        for child in self.children:
            if isinstance(child, str):
                parts.append(child)
            elif child.tag == 'br':
                parts.append(' ')
            elif 'ok' in child.cls() or 'bad' in child.cls():
                parts.append(' ✅ ' if 'ok' in child.cls() else ' ❌ ')
            elif 'frac' in child.cls() and child.text(skip):
                parts.append(f' ({child.text(skip)}) ')
            elif not set(child.cls()) & set(skip) and child.tag not in ('script', 'style', 'small'):
                parts.append(' ' + child.text(skip) + ' ')
        return ' '.join(''.join(parts).split())


def _tree(page):
    from html.parser import HTMLParser
    root = _Node('root', [])

    class Parser(HTMLParser):
        node = root

        def handle_starttag(self, tag, attrs):
            child = _Node(tag, attrs, self.node)
            self.node.children.append(child)
            if tag not in ('br', 'col', 'img', 'meta', 'link', 'i'):
                self.node = child

        def handle_endtag(self, tag):
            node = self.node
            while node is not root and node.tag != tag:
                node = node.parent
            if node is not root:
                self.node = node.parent

        def handle_data(self, data):
            self.node.children.append(data)

    Parser(convert_charrefs=True).feed(page)
    return root


def _cell(node):
    text = node.text().replace('|', '\\|')
    small = ' '.join(' '.join(s.text(skip=()).split()) for s in node.find(lambda n: n.tag == 'small'))
    if small:
        text = f'{text} <sub>{small}</sub>' if text else small
    return f'**{text}**' if text and 'best' in node.cls() else text


def markdown(page):
    """The overview as Markdown, read from the drawn page so both always show the same numbers."""
    root = _tree(page)
    one = lambda test: next(iter(root.find(test)), None)
    h1, sub, pill = one(lambda n: n.tag == 'h1'), one(lambda n: 'sub' in n.cls()), one(lambda n: 'pill' in n.cls())
    out = [f'# {h1.text() if h1 else "Results"}', '']
    if pill:
        out += [f'*{pill.text()}*', '']
    if sub:
        out += [sub.text(), '']
    out += ['The same numbers as the [overview graphic](overview-dark.png), redrawn after each run. '
            'Bold marks the best value in each row.', '']
    for card in root.find(lambda n: n.tag == 'section' and 'card' in n.cls()):
        h2 = one_in(card, 'h2')
        tag = one_in(card, 'small', inside=h2) if h2 else None
        title = ' '.join(c if isinstance(c, str) else '' for c in h2.children).strip() if h2 else ''
        out += [f'## {title}', '']
        hint = next(iter(card.find(lambda n: 'hint' in n.cls())), None)
        if tag or hint:
            out += [' · '.join(x for x in ((f'*{tag.text(skip=())}*' if tag else ''), hint.text() if hint else '') if x), '']
        rows = card.find(lambda n: 'bar-row' in n.cls())
        if rows:
            out += ['| Plugin | Result | Detail |', '| --- | ---: | --- |']
            for row in rows:
                name = next(iter(row.find(lambda n: 'name' in n.cls())))
                val = next(iter(row.find(lambda n: 'val' in n.cls())))
                note = ' '.join(s.text(skip=()) for s in val.find(lambda n: n.tag == 'small'))
                label = val.text()
                label = f'**{label}**' if 'best' in row.cls() else label
                ref = '*' if 'ref' in row.cls() else ''
                out.append(f'| {ref}{name.text()}{ref} | {label} | {note.replace("|", "/")} |')
            out.append('')
        for table in card.find(lambda n: n.tag == 'table'):
            head = [th.text() for th in table.find(lambda n: n.tag == 'th')]
            out += ['| ' + ' | '.join(h or ' ' for h in head) + ' |', '| --- |' + ' ---: |' * (len(head) - 1)]
            notes = []
            for tr in table.find(lambda n: n.tag == 'tr' and n.parent.tag == 'tbody'):
                cells = [_cell(td) for td in tr.children if isinstance(td, _Node) and td.tag == 'td']
                if 'groupr' in tr.cls() or len(cells) == 1:
                    if len(tr.text()) > 60:
                        notes.append(tr.text())  # a note under the table, not a group heading
                    else:
                        out.append(f'| ***{tr.text()}*** |' + ' |' * (len(head) - 1))
                    continue
                if 'total' in tr.cls() and cells and not cells[0].startswith('**'):
                    cells[0] = f'**{cells[0]}**'
                out.append('| ' + ' | '.join(cells + [''] * (len(head) - len(cells))) + ' |')
            out += [''] + [f'> {n}  ' for n in notes] + ([''] if notes else [])
    foot = one(lambda n: n.tag == 'footer')
    if foot:
        lines, line = [], []
        for span in (c for c in foot.children if isinstance(c, _Node)):
            for child in span.children + [_Node('br', [])]:
                if isinstance(child, _Node) and child.tag == 'br':
                    lines.append(' '.join(' '.join(line).split()))
                    line = []
                else:
                    line.append(child if isinstance(child, str) else child.text(skip=()))
        out += ['---', ''] + [l.replace('The accent marks', 'Bold marks') + '  ' for l in lines if l] + ['']
    return '\n'.join(out)


def one_in(node, tag, inside=None):
    return next(iter((inside or node).find(lambda n: n.tag == tag)), None)


def chrome():
    for candidate in (os.environ.get('BENCH_CHROME'), 'google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser',
                      '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'):
        if candidate and (shutil.which(candidate) or os.path.exists(candidate)):
            return shutil.which(candidate) or candidate
    return None


def render(html_path, png_path, height):
    binary = chrome()
    if not binary:
        return False
    subprocess.run([binary, '--headless=new', '--disable-gpu', '--hide-scrollbars', '--force-device-scale-factor=2',
                    f'--window-size={WIDTH},{height}', '--virtual-time-budget=4000', f'--screenshot={os.path.abspath(png_path)}',
                    'file://' + os.path.abspath(html_path)], check=True, capture_output=True, timeout=120)
    return os.path.exists(png_path)


def write(dirs, output, labels=None, theme='dark', title=None, all_versions=False):
    os.makedirs(output, exist_ok=True)
    page, height = build(dirs, labels, theme, title, all_versions)
    html_path = os.path.join(output, 'overview.html')
    with open(html_path, 'w') as handle:
        handle.write(page)
    with open(os.path.join(output, 'overview.md'), 'w') as handle:
        handle.write(markdown(page))
    png = os.path.join(output, 'overview.png')
    try:
        rendered = render(html_path, png, height)
    except (subprocess.SubprocessError, OSError):
        rendered = False
    return html_path, png if rendered else None


def main():
    parser = argparse.ArgumentParser(prog='bench.overview')
    parser.add_argument('runs', nargs='+')
    parser.add_argument('--output', required=True)
    parser.add_argument('--label', action='append', default=[], help='product-id=Display name')
    parser.add_argument('--theme', choices=['dark', 'light'], default='dark')
    parser.add_argument('--title')
    parser.add_argument('--all-versions', action='store_true', help='also show older versions of the same plugin')
    args = parser.parse_args()
    html_path, png = write(args.runs, args.output, dict(x.split('=', 1) for x in args.label), args.theme, args.title, args.all_versions)
    print(html_path)
    print(png or 'overview.png not rendered: no Chrome or Chromium found (set BENCH_CHROME)')


if __name__ == '__main__':
    main()
