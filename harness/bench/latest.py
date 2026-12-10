"""The overview for the README: the newest complete result of every product in every family, from this repository's
workflow runs.

  GH_TOKEN=... python3 -m bench.latest --repo gerolndnr/mc-antivpn-bench --output docs/overview

Reads, newest first, successful `benchmark` runs started by hand or by the schedule, and takes per family and per
product the newest result of that product. A run that measured only some products (a product added later) therefore
adds those products and leaves the others' results in place. Per family only each plugin's newest version is kept, so
a new release replaces the old one family by family as it is measured.
  - Plugins only from runs without API keys (METHODOLOGY 5): a run that had a key configured is skipped for every
    plugin family, also the earlier `enforce` runs whose keyless ProxyCheck requests got the free key attached.
  - Detection: the `enforce` profile. A chunk counts only together with the other chunks of the same series; a run
    limited to part of the dataset never counts.
  - Performance on Velocity only.
  - Providers: per service the newest run in which it answered; a service that was down keeps its earlier result.
  - Never a run that measured an unreleased candidate (adapter `pre_release`).
  - The window is the newest `--limit` runs, and after them the runs the previous latest.json used, as long as their
    artifacts exist. Families that are not measured every night (everything but detection) would otherwise drop out
    once 250 nightly detection runs have passed (it happened from 31 Oct to 13 Nov 2026).
Writes overview-dark.png, overview-light.png and latest.json (which runs each product came from). Display names can
be set in <output>/labels.json ({"product-id": "Name"}).
"""
import argparse
import glob
import json
import os
import shutil
import subprocess
import tempfile

from . import dataset, overview, score

FAMILIES = ['functional', 'failure', 'redis', 'detection', 'performance', 'ramp', 'providers']
# Result folders per family; the first one decides whether a run has a result for a product.
FOLDERS = {'functional': ['platform', 'clean-install', 'upgrade', 'invalid-reload', 'secrets'], 'failure': ['failure'],
           'redis': ['redis'], 'detection': ['detection'], 'performance': ['performance'], 'ramp': ['performance'], 'providers': ['providers']}
HEADLINE = ['enforce']
OPTIMAL = 'optimal'
# The optimal series (each plugin's best configuration with free keys) is out of the overview and the nightly runs
# from 28 Nov 2026 until the owner decides otherwise (METHODOLOGY, correction log). Its runs stay in the artifacts.
OPTIMAL_SHOWN = False
LICENCE_KEYS = ('jarvis',)  # engine.LICENCE_KEYS; latest stays importable without the harness packages  # each plugin's best configuration with free keys (METHODOLOGY 4)


def gh(*args):
    return subprocess.run(['gh', *args], check=True, capture_output=True, text=True).stdout


def runs(repo, limit):
    """The newest `limit` successful manual and nightly runs, newest first. Paged: pushes also start the workflow
    (contract tests only), and a busy day must not push a plugin's only result of a family out of reach."""
    out, page = [], 1
    while len(out) < limit:
        data = json.loads(gh('api', f'repos/{repo}/actions/workflows/bench.yml/runs?status=success&per_page=100&page={page}'))
        batch = data.get('workflow_runs', [])
        out += [r for r in batch if r.get('event') in ('workflow_dispatch', 'schedule')]
        if len(batch) < 100:
            break
        page += 1
    return out[:limit]


def previous_runs(repo, previous, seen):
    """The runs the previous overview used that are outside the window, newest first, as `runs` returns them."""
    ids = sorted({str(r) for rs in ((previous or {}).get('runs') or {}).values() for r in rs} - {str(s) for s in seen},
                 key=int, reverse=True)
    out = []
    for run_id in ids:
        try:
            out.append(json.loads(gh('api', f'repos/{repo}/actions/runs/{run_id}')))
        except subprocess.CalledProcessError:
            continue  # deleted run: its results are gone
    return out


def download(repo, run_id, base):
    target = os.path.join(base, str(run_id))
    if not os.path.isdir(target):
        try:
            gh('run', 'download', str(run_id), '-R', repo, '-n', 'results-public', '-D', target)
        except subprocess.CalledProcessError:
            os.makedirs(target, exist_ok=True)  # expired or missing artifact: an empty folder, skipped below
    return target


def pre_release(product_id):
    path = os.path.join(overview.ROOT, 'products', f'{product_id}.json')
    return os.path.exists(path) and bool(json.load(open(path)).get('pre_release'))


def withheld(product_id):
    """A product whose results are held back from the overview until a doubt about the measurement is resolved; the
    adapter's `withheld` says why (METHODOLOGY, correction log). Its runs continue and stay in the run artifacts."""
    path = os.path.join(overview.ROOT, 'products', f'{product_id}.json')
    return os.path.exists(path) and bool(json.load(open(path)).get('withheld'))


def load(path):
    try:
        with open(path) as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def product_files(folder, family):
    """{product: [paths]} of one run and family (performance: Velocity only)."""
    out = {}
    for sub in FOLDERS[family]:
        for path in sorted(glob.glob(os.path.join(folder, sub, '*.json'))):
            record = load(path)
            if not isinstance(record, dict) or 'product' not in record:
                continue
            if family == 'performance' and record.get('platform', 'velocity') != 'velocity':
                continue
            if family == 'performance' and 'ramp' in record and 'burst' not in record:
                continue  # a ramp-only run measures the limit, not the stress test the README shows
            if family == 'ramp' and (not record.get('ramp') or any(
                    step.get('template_misses') for step in record['ramp'].get('steps') or [])):
                continue  # unanswered services: an older clean ramp of the product stays in the overview
            out.setdefault(record['product'], []).append(path)
    if family == 'functional':
        # A product counts as measured here only with a platform result.
        out = {p: files for p, files in out.items() if any(os.sep + 'platform' + os.sep in f for f in files)}
    return out


def detection_passes(folder, total):
    """[(profile, chunk or None, path, products)] of one run; passes over part of the dataset are left out."""
    out = []
    for path in sorted(glob.glob(os.path.join(folder, 'detection', '*.json'))):
        record = load(path)
        if not isinstance(record, dict) or 'rows' not in record:
            continue
        chunk = record.get('chunk')
        subjects = {r['subject'] for r in record['rows']}
        if not chunk and len(subjects) < total:
            continue
        products = sorted({p for r in record['rows'] for p in r.get('products', {})})
        out.append((record.get('profile', 'enforce'), chunk, path, products))
    return out


def keyed_run(manifest):
    """A plugin run in which an API key was configured (or one that does not say): never shown for plugins."""
    if manifest.get('family') == 'providers':
        return False
    present = (manifest.get('environment') or {}).get('keys_present')
    # A licence key a plugin cannot work without (Jarvis) does not make a run keyed (METHODOLOGY 4).
    return present is None or any(v for k, v in present.items() if k not in LICENCE_KEYS)


def select(repo, base, limit=250, previous=None, dates=None):
    """{family: {product: [(run_id, folder, paths)]}} and the providers folder. Family `detection` is the standard pass
    (as shipped, no keys); `detection-optimal` each plugin's best configuration with free keys, from keyed runs."""
    chosen = {family: {} for family in FAMILIES if family not in ('providers', 'detection')}
    detection = {}  # product -> (profile, core) -> [(run_id, folder, [paths])]
    pending = {}  # (product, profile, core, n) -> {k: (run_id, folder, path)}
    providers = None
    window = runs(repo, limit)
    # Older runs the previous overview used come after the window, so a newer result always wins (first one counts).
    for run in window + previous_runs(repo, previous, [r['id'] for r in window]):
        if dates is not None:
            dates[str(run['id'])] = (run.get('created_at') or '')[:10]
        folder = download(repo, run['id'], base)
        manifest = load(os.path.join(folder, 'manifest.json')) or {}
        if any(pre_release(p) for p in manifest.get('products', [])):
            continue  # the README shows released versions only; a candidate's runs stay in their own overview
        run_id = str(run['id'])
        keyed = keyed_run(manifest)
        summary = load(os.path.join(folder, 'providers', 'summary.json'))
        if summary and summary.get('services'):
            providers = providers or dict(newest=(run_id, folder, summary), services={})
            for sid, entry in summary['services'].items():
                taken = providers['services'].get(sid)
                if taken is None or (score.unavailable(taken[2]) and not score.unavailable(entry)):
                    providers['services'][sid] = (run_id, folder, entry, summary.get('meta') or {})
        if not keyed:
            for family in chosen:
                for product, files in product_files(folder, family).items():
                    chosen[family].setdefault(product, [(run_id, folder, files)])
        version = dataset.run_version(manifest)
        core = dataset.core_of(version)
        # Complete means the whole main dataset: residential VPN exits come only with their sealed file (bench.p2p), and
        # the overview counts every product on the addresses all of them were measured on.
        for profile, chunk, path, products in detection_passes(folder, sum(1 for e in dataset.public_items(version) if e.get('cohort') != 'residential_vpn')):
            # A run with keys counts only for the optimal profile; the optimal profile only from a run with keys.
            if keyed != (profile == OPTIMAL):
                continue
            for product in products:
                done = detection.setdefault(product, {})
                if (profile, core) in done:
                    continue
                if not chunk:
                    done[(profile, core)] = [(run_id, folder, [path])]
                    continue
                k, n = chunk.split('/')
                series = pending.setdefault((product, profile, core, n), {})
                series.setdefault(k, (run_id, folder, path))
                if len(series) == int(n):
                    done[(profile, core)] = [(r, f, [p]) for _, (r, f, p) in sorted(series.items())]
    # Each table compares the plugins it shows (newest version each; an older version is not drawn, so it must not hold
    # the others back) on one dataset core: the newest core every one of them has a complete pass on. A core every
    # shown plugin lacks waits until all are measured on it.
    # Per family the newest version that family has a result for (owner decision, 28 Nov 2026): a new release shows
    # wherever it has been measured, an older one fills the families it has not reached yet.
    def table(profiles, fallback):
        having = [p for p in detection if any(x in profiles for x, _ in detection[p])]
        measured = [p for p in having if p in set(overview.newest_only(having))]
        cores = sorted({c for p in measured for x, c in detection[p] if x in profiles}, key=lambda c: (c != 'v1', c), reverse=True)
        pick = next(((x, c) for c in cores for x in profiles if all((x, c) in detection[p] for p in measured)), fallback)
        return {p: detection[p][pick] for p in measured if pick in detection[p]}, pick
    detection = {p: v for p, v in detection.items() if not withheld(p)}
    for family in chosen:
        chosen[family] = {p: v for p, v in chosen[family].items() if not withheld(p)}
        newest = set(overview.newest_only(list(chosen[family])))
        chosen[family] = {p: v for p, v in chosen[family].items() if p in newest}
    chosen['detection'], pick = table(HEADLINE, ('enforce', 'v1'))
    chosen['detection-optimal'] = table([OPTIMAL], None)[0] if OPTIMAL_SHOWN else {}
    return chosen, providers, pick[0]


def merge(chosen, providers, profile, base):
    """One folder per family and source run, holding only the products taken from that run (and its manifest), so
    overview.build counts every product once."""
    dirs = {}
    for family, by_product in chosen.items():
        by_run = {}
        for product, sources in by_product.items():
            for run_id, folder, files in sources:
                by_run.setdefault((run_id, folder), {})[product] = files
        for (run_id, folder), products in sorted(by_run.items()):
            target = os.path.join(base, 'merged', family, run_id)
            os.makedirs(target, exist_ok=True)
            if os.path.exists(os.path.join(folder, 'manifest.json')):
                shutil.copy(os.path.join(folder, 'manifest.json'), target)
            for product, files in products.items():
                for path in files:
                    sub = os.path.join(target, os.path.basename(os.path.dirname(path)))
                    os.makedirs(sub, exist_ok=True)
                    if family in ('detection', 'detection-optimal'):
                        # A pass holds every product of its run: keep the rows of the products taken from it.
                        record = load(path)
                        keep = set(products)
                        out = os.path.join(sub, os.path.basename(path))
                        if os.path.exists(out):
                            continue
                        record['rows'] = [dict(r, products={p: v for p, v in r['products'].items() if p in keep})
                                          for r in record['rows']]
                        with open(out, 'w') as handle:
                            json.dump(record, handle)
                    else:
                        shutil.copy(path, sub)
            dirs.setdefault(family, []).append(target)
    if providers:
        # One summary: every service from its newest run in which it answered (a service that was down in, or not part
        # of, the newest run keeps its earlier result, labelled with that run's date; one only left out of it is labelled only from another day); the chains
        # and meta of the newest run.
        run_id, folder, newest = providers['newest']
        target = os.path.join(base, 'merged', 'providers', run_id)
        os.makedirs(os.path.join(target, 'providers'), exist_ok=True)
        if os.path.exists(os.path.join(folder, 'manifest.json')):
            shutil.copy(os.path.join(folder, 'manifest.json'), target)
        services, kept = {}, []
        dirs['providers'] = [target]
        for sid, (rid, src, entry, meta) in providers['services'].items():
            entry = dict(entry)
            if rid != run_id:
                # Down in the newest run: always tagged. Only left out of it (a run of a few services): tagged when
                # the earlier run is from another day.
                day = (meta.get('started') or '')[:10]
                if sid in (newest.get('services') or {}) or day != ((newest.get('meta') or {}).get('started') or '')[:10]:
                    entry['from_date'] = day
                extra = os.path.join(base, 'merged', 'providers', rid)
                if not os.path.exists(extra):
                    os.makedirs(extra)
                    if os.path.exists(os.path.join(src, 'manifest.json')):
                        shutil.copy(os.path.join(src, 'manifest.json'), extra)
                    dirs['providers'].append(extra)
            services[sid] = entry
            # The answers behind the entry, so the overview can recount it without stale addresses (bench.freshness).
            # Stable ids: services can come from runs on different dataset versions.
            source = os.path.join(src, 'providers', 'answers.jsonl')
            if os.path.exists(source):
                ids = dataset.stable_ids(dataset.run_version(load(os.path.join(src, 'manifest.json')) or {}))
                with open(source) as answers:
                    for line in answers:
                        row = json.loads(line)
                        if row.get('service') == sid:
                            kept.append(json.dumps(dict(row, id=ids.get(row['id'], row['id']))) + '\n')
        with open(os.path.join(target, 'providers', 'summary.json'), 'w') as handle:
            json.dump(dict(newest, services=services), handle)
        if kept:
            with open(os.path.join(target, 'providers', 'answers.jsonl'), 'w') as handle:
                handle.writelines(kept)
    return dirs


def sources(chosen, providers):
    out = {family: {p: sorted({s[0] for s in srcs}) for p, srcs in sorted(by.items())} for family, by in chosen.items()}
    if providers:
        out['providers'] = {sid: [rid] for sid, (rid, _, _, _) in sorted(providers['services'].items())}
    return out


def main():
    parser = argparse.ArgumentParser(prog='bench.latest')
    parser.add_argument('--repo', required=True)
    parser.add_argument('--output', required=True)
    parser.add_argument('--limit', type=int, default=250)
    args = parser.parse_args()
    labels_path = os.path.join(args.output, 'labels.json')
    labels = json.load(open(labels_path)) if os.path.exists(labels_path) else {}
    with tempfile.TemporaryDirectory() as base:
        previous = load(os.path.join(args.output, 'latest.json'))
        dates = {}
        chosen, providers, profile = select(args.repo, base, args.limit, previous, dates)
        if not any(chosen.values()) and not providers:
            raise SystemExit('no complete results found')
        dirs = merge(chosen, providers, profile, base)
        used = sources(chosen, providers)
        os.makedirs(args.output, exist_ok=True)
        with tempfile.TemporaryDirectory() as out:
            for theme in ('dark', 'light'):
                html_path, png = overview.write(dirs, os.path.join(out, theme), labels, theme)
                if not png:
                    raise SystemExit('overview.png not rendered: no Chrome or Chromium found (set BENCH_CHROME)')
                # move, not os.replace: the runner's /tmp is a different filesystem since Oct 2026 (EXDEV)
                shutil.move(png, os.path.join(args.output, f'overview-{theme}.png'))
                if theme == 'dark':
                    # The same numbers as a Markdown page, linked from the README (overview.markdown).
                    shutil.move(os.path.join(out, theme, 'overview.md'), os.path.join(args.output, 'RESULTS.md'))
    runs_used = {family: sorted({r for rs in by.values() for r in rs}) for family, by in used.items()}
    with open(os.path.join(args.output, 'latest.json'), 'w') as handle:
        json.dump(dict(runs=runs_used, products=used, detection_profile=profile), handle, indent=2, sort_keys=True)
        handle.write('\n')
    print(json.dumps(dict(runs=runs_used, detection_profile=profile)))
    for family, line in stale(runs_used, dates).items():
        print(f'::warning::{family}: {line}')


def stale(runs_used, dates, days=30, today=None):
    """Families whose newest shown run is older than `days`, or that have no result at all."""
    import datetime
    today = today or datetime.date.today()
    out = {}
    for family in FAMILIES + (['detection-optimal'] if OPTIMAL_SHOWN else []):
        shown = [dates.get(str(r)) for r in runs_used.get(family, [])]
        shown = [d for d in shown if d]
        if not runs_used.get(family):
            out[family] = 'no result in the overview'
        elif shown and (today - datetime.date.fromisoformat(max(shown))).days > days:
            out[family] = f'newest result from {max(shown)}, older than {days} days'
    return out


if __name__ == '__main__':
    main()
