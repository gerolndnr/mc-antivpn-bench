# Methodology (v1)

This document is the measurement contract. It was written and committed **before** the first full run. Results that are published must say which commit of this file produced them, and any later change to a decision rule gets a new version number. A change after a result is known never silently replaces the old rule.

The bar: a developer of a competing plugin should be able to read this, rerun it and agree that their product was measured the way they would measure it themselves. Where that is impossible, the limitation is stated here rather than hidden in a number.

## 1. Conflict of interest and safeguards

The suite is written and run by the maintainers of **Connection Guard**, one of the products under test. The safeguards against that bias:

1. **Unmodified products.** Every product is the published JAR, downloaded from its official listing and checked against the listing's checksum. No product is patched, decompiled or re-implemented inside the harness.
2. **The same environment for everyone.** One container image, JDK, server build, client, set of subjects, fault model and latency model for every product, configured by data files in [`products/`](products). The harness has no product-specific code paths beyond those files.
3. **Shipped and documented configurations only.** Products run as shipped, with the single step their own documentation names to switch on blocking (section 4); that standard run gets no API key. A second run, `optimal`, uses each product's best documented configuration with free keys (section 4). The two are shown side by side, never mixed. Every edit is listed in the adapter.
4. **Record once, serve to all.** When products send the same request to the same provider, they all get the same recorded answer (section 5). Time drift between products cannot favour anyone.
5. **No combined score.** Every question is answered separately, per cohort, with its denominator, uncertainty and raw rows. The report never ranks products on a weighted total.
6. **Everything public except volunteers' addresses.** Raw join rows, console logs and egress logs, all with subject addresses replaced by dataset ids. The adapters and this document are public too.
7. **Right of reply** (section 10). Any product author can contest an adapter, a profile or a result before or after publication. Corrections are re-measured and the original kept in the history.

## 2. Products

| Product | Version | Source | Licence |
| --- | --- | --- | --- |
| Connection Guard | 0.7.0 (release, adapter `connection-guard-070`); 0.6.2 (adapter `connection-guard-062`) for earlier runs and the upgrade test, 0.6.1, 0.6.0 (c4b67eb) and 0.5.1 for earlier runs; release candidates from CI (adapter `connection-guard-candidate`, never in the overview) | [Modrinth](https://modrinth.com/plugin/connectionguard), GitHub release | MIT |
| FoxGate AntiVPN (free) | 1.2.0-pre12 (adapter `foxgate-pre12`); 1.2.0-pre10 (adapter `foxgate`) for earlier runs and the upgrade test | [Modrinth](https://modrinth.com/plugin/foxgate) | All rights reserved |
| ProxyShield | 3.2.0 (adapter `proxyshield-320`, Modrinth version number 3.2.0-RELEASE, one universal JAR for every platform); 3.1.0 (adapter `proxyshield-310`) for earlier runs and the upgrade test, 2.5.1 (adapter `proxyshield`) for earlier runs | [Modrinth](https://modrinth.com/plugin/proxyshield) | GPL-3.0 |
| VPNGuard | 1.2.0 | [Modrinth](https://modrinth.com/plugin/vpnguard) | All rights reserved |
| KauriVPN (Kauri AntiVPN) | 1.10.1.1; 1.10.1.2 on Folia (published for Folia only) | [Modrinth](https://modrinth.com/plugin/kauri-antivpn) | Apache-2.0 |
| AdvancedAntiVPN | 2.31.8 (one JAR for Spigot/Paper, BungeeCord and Velocity) | [SpigotMC](https://www.spigotmc.org/resources/101081/), paid, bought | Commercial |
| Jarvis AntiVPN | 0.5.26 (native Paper/Folia, Velocity and BungeeCord builds) | [Modrinth](https://modrinth.com/plugin/jarvis-antivpn) | All rights reserved |
| Baseline: ProxyCheck.io API | v2, `vpn=1&asn=1` | direct | service |
| Baseline: VPNAPI.io API | `/api/{ip}` | direct | service |

**Selection rule.** The newest version on Modrinth whose listed loaders include the platform under test. Where a product publishes per-platform builds, each platform gets its native build. Pins with SHA-512: [`products/modrinth-pins.json`](products/modrinth-pins.json).

**Bought products.** AdvancedAntiVPN is sold only on SpigotMC. The benchmark owner bought it at the listed price, like any server owner; its author did not provide it.
- Every SpigotMC premium download carries its buyer's id, which AdvancedAntiVPN prints at startup and sends in its licence check. So the JAR, its hash and that id are kept in a private repository, not here.
- CI downloads it only into the git-ignored cache. The public pin ([`products/private-pins.json`](products/private-pins.json)) names the version only.
- Public logs show the buyer id as `<purchaser>`. A run whose public results still contain it uploads none ([`harness/bench/private.py`](harness/bench/private.py)).
- Without the owner's copy the product is left out, so others cannot reproduce this row without buying it themselves.

**Licence keys (Jarvis AntiVPN).** Jarvis is a client for the hosted JarvisGuard service and checks nobody without the licence key of a free account; every detection setting lives in that account's web panel. Its key is therefore part of the one documented step to make it work, like the enforcement switch of other products: it is set in every run, also in the keyless standard run, and a run counts as keyless when this is its only key. The benchmark owner created the account; its panel stays at the defaults of a new account. The key goes into `config.yml` as itself (`{licence:jarvis}`), unlike API keys: Jarvis signs requests and checks its list signatures with it locally, so a canary swapped on the wire broke it (correction of 13 October 2026). Every result masks the key as `<SECRET:jarvis>`. Unlike v4Guard below, it needs no per-instance linking, so a fresh instance works from the key alone.

**Not in v1:**
- *AntiVPN-X*: no product of that name was found on Modrinth, Hangar, SpigotMC or GitHub on 2026-10-05.
- *v4Guard*: the connector checks nothing until the server is linked to a v4Guard account in its web dashboard ("This instance is not connected to a company! We're not processing your checks."), every fresh instance gets a new link code, all settings live in that dashboard, and the connector talks to its service over a WebSocket (Socket.IO) that the interposer can neither record nor fault. Checked 7 October 2026.

Either can be added through an adapter (section 10).

## 3. Environment

- **Image.** [`harness/docker/Dockerfile`](harness/docker/Dockerfile) on Eclipse Temurin **JDK 25** (LTS). JDK 25 is the only JDK on which every product under test loads: FoxGate 1.2.0-pre10 is compiled for class file 69 and fails on JDK 21. A JDK 21 image is built as a separate compatibility row and is not mixed into any measurement.
- **Platforms.** All are pinned with the distributor's checksum:
  - Paper 1.21.11 build 132
  - Folia 1.21.11 build 14
  - Velocity 3.5.1 build 615
  - BungeeCord build 2102 (Jenkins publishes no checksum; the SHA-256 is locked at first download)

  1.21.11 is the newest Minecraft version that **every** product declares.
- **Topologies.**
  - Paper and Folia run standalone with the PROXY protocol on.
  - Velocity and BungeeCord run with the product on the proxy and a plain Paper backend without any product (modern or legacy forwarding).
- **Client.** [`mcclient.py`](harness/bench/mcclient.py) speaks protocol 774. The subject address arrives in a PROXY protocol v2 header, so the server software, not the product, parses it. Every account name is unique, and all servers run in offline mode.
- **Fixture-wide settings.** These are applied identically to every product, because otherwise they would act before the product and mask it:
  - Paper's `connection-throttle` is set to `-1`.
  - Velocity's `login-ratelimit` is set to `0`.
  - BungeeCord's `connection_throttle` is set to `-1`.
  - bStats is off globally, because benchmarks must not inflate anyone's public statistics.
- **Hardware.**
  - Official runs use GitHub-hosted `ubuntu-latest` runners; each run records CPU model, vCPU count and memory in `manifest.json`.
  - Timings are only compared within one run on one runner.
  - Local runs serve development only.

## 4. Profiles

| Profile | Meaning | Applies to |
| --- | --- | --- |
| `shipped` | The JAR as downloaded, first start, nothing changed | clean install |
| `enforce` | `shipped` plus the **one** step the product's own documentation names to make it refuse connections. CG: `operation.mode: ENFORCE`. VPNGuard: `join-enforcement.enabled: true` (= `/vpnkick on`). FoxGate and ProxyShield block out of the box, so no step. | headline detection, false positives, failure safety, performance, Redis, platforms, reload |
| `proxycheck_key` | `enforce` plus the free ProxyCheck key only, set through each product's documented key field. **Not run since 13 October 2026:** plugins get no keys. | (was: detection quality per decision) |
| `free_keys` | `enforce` plus a free ProxyCheck key and a free VPNAPI key, set through each product's documented key fields. Since 13 October 2026 only with canary keys, which no provider accepts. | secret leakage |
| `optimal` | Each product's best configuration: only its own documented options and services, free keys in its documented key fields, chosen from the `providers` answers (7.9) by replaying the product's documented decision rule (failover order, or how many services must agree). The adapter's note gives the choice and the numbers. | second detection table, with keys (from 13 October 2026) |

Profiles are data in each adapter. Section 10 explains how to contest them.

**How `optimal` is chosen.**
- Only options and services the product documents; nothing it would not let an operator do.
- Free keys only (ProxyCheck, VPNAPI, IPHub, ipapi.is, IPLocate, IPQualityScore once set); no paid plan, no paid licence.
- Choices are made on the `providers` runs of 7 and 13 October 2026 and measured afterwards on new nights. The detection runs share most of the core addresses with those runs, so the choice is fitted to part of the data it is measured on. The table says so.
- Services left out on purpose:
  - GetIPIntel: 500 a day, 15 a minute, and a real contact address that a burst could get banned.
  - IPHunter: 6.2 points in the providers run.
- A product's author can contest the choice (section 10).

**Why "shipped" is not the headline.** Two products block nobody out of the box: CG in OBSERVE mode and VPNGuard with enforcement off. Calling that 0 % detection would measure a deliberate default, not the detection. The clean-install family still reports the as-shipped behaviour on its own.

## 5. Egress model

All outbound TCP of the product JVM is redirected by iptables to the **interposer**, an HTTP/1.1 and HTTP/2 TLS terminator with a throwaway CA. That CA is trusted only by the container's JDK.

- **Record once, serve to all.** A request is keyed by method, host, path, sorted query and auth headers, with secrets redacted and the body hashed. The first identical request is forwarded upstream; every later one, from any product, gets the recorded answer. Concurrent identical requests share one upstream call (single flight). Answers with status 429 or ≥ 500 are never recorded, so a transient provider error cannot be frozen into the dataset.
- **Downloaded lists** (Tor list, X4BNet, proxy lists) follow the same rule. Two products that use the same list see the same list content. Conditional request headers (`If-None-Match`, `If-Modified-Since`) are removed and `304` answers are never recorded, so every product always receives the full list body.
- **Telemetry, updaters and library downloads are blocked during measurement.** These are bStats, Sentry, CG Cloud, GitHub/Spigot/Modrinth/Paper version APIs and Maven repositories. Libraries are installed in the product's first start (the installed template), and FoxGate's self-updater could otherwise replace the artifact under test. After every case the harness checks that the product JAR's SHA-256 is unchanged and that no new JAR appeared.
- **Quota normalisation.**
  - *ProxyCheck:* keyless ProxyCheck allows 100 queries per day per egress address. **Since 13 October 2026 nothing is attached:** plugins get no key, so a plugin that asks ProxyCheck without a key gets its 100 answers a day, as on a real server. Detection therefore runs every plugin on a runner of its own (7.1), so plugins never share those 100. Before, the interposer attached the operator's free key to keyless ProxyCheck requests.
  - *Other keyless services:* the subject pace (one subject per 5 s) keeps all products together under ip-api's 45 requests per minute.
- **Keys.** Plugin runs get no real key: `bench` drops `PROXYCHECK_KEY` and `VPNAPI_KEY` before the interposer starts, for every family except `providers` (7.9), whatever the caller passed. Before 13 October 2026, real keys existed only in the interposer process (environment variables, never in a product JVM's environment). Product configurations hold format-compatible **canaries**. The interposer swaps a canary for the real key only toward the host that key belongs to. Everywhere else the canary stays, which is what makes leakage measurable (section 7.8).
- **Unknown egress.** Hosts that match no rule are recorded and appear in the per-case egress log. Non-HTTP egress (raw TCP) is refused and logged.

## 6. Detection dataset

**Versions and cadence.** Addresses change at different speeds, so the dataset is renewed in parts (from 8 October 2026, `datasets/detection-v2/`):

| Part | Renewed | Where |
| --- | --- | --- |
| Tor exits, public proxies | daily, at 00:05 UTC; the nightly detection runs start when it is built (`dataset` workflow) | `detection-v2/<date>/` |
| VPN servers (commercial, new, IPv6), home and mobile probes | weekly, on the first build of an ISO week (RIPE Atlas archive of the day before) | `detection-v2/core/<year>-W<week>/` |
| Freshness of Tor exits and proxies | at every run start (`bench.freshness`, below) | `datasets/freshness/` |

- A day's version is the week's core plus that day's Tor exits and proxies; `detection-v2/CURRENT` names the newest. Each run records the version it used.
- Sampling is deterministic per part (seed derived from `20261005` and the week or date). The cohorts, sizes and rules are those of v1 below.
- An address keeps its id across versions (a hash of the address, or of the probe id and address family for volunteers). A table that combines runs counts every product on the addresses measured for all of them.
- A table compares plugins on one core: the newest core on which every plugin shown has a complete keyless pass. Until every plugin is measured on a new core, the table stays on the previous one; within a week it follows the newest night.
- **VPN operators (from core 2026-W49).** `commercial_vpn` draws from 25 operators instead of 5, at most 10 addresses each (one per /24), 250 in all: Mullvad, NordVPN, PIA, IVPN, Surfshark, AirVPN, Windscribe, OVPN, AzireVPN, PrivadoVPN, vpn.ac, FastestVPN, WorldVPN and NymVPN from their own APIs, server pages and configuration archives; CyberGhost, ExpressVPN, Giganews, IPVanish, ProtonVPN, PureVPN, SlickVPN, TorGuard, VPN Unlimited, VPNSecure and VyprVPN, which publish no list, from the copy of their server data in gluetun-servers (MIT), host names resolved at build time. NymVPN gateways in home networks and those whose last probe could not route to the internet are left out. `vpn_v6` draws from every operator that publishes IPv6 addresses (Mullvad, AirVPN, NymVPN). An operator whose data cannot be fetched is left out of that week's core and named in its manifest (`operators_unavailable`).
- The performance family keeps drawing its join wave around v1's home addresses, so its numbers stay comparable while the detection dataset is renewed.
- **Source gate.** A source list whose upstream file has not changed for more than 14 days is left out of the day's build, with the date in the manifest. vakhov's proxy list is left out for this reason; proxies then need to be on both monosans and proxifly.
- `python3 -m bench.dataset build-day [date]` builds a version; `python3 -m bench.dataset materialize <version>` rebuilds its private file from the public one and the RIPE Atlas archive and checks the hash.

**v1** (5 October 2026, every run before 8 October):

[`datasets/detection-v1/`](datasets/detection-v1) contains 692 addresses. Ground truth comes **only** from the party that operates the address, never from a detection provider and never from agreement between providers.

| Cohort | n | Label | Ground truth | Strength |
| --- | --- | --- | --- | --- |
| `commercial_vpn` | 125 | vpn | Server lists published by Mullvad, NordVPN, PIA, IVPN and Surfshark (25 each, at most one per /24, spread over countries; NordVPN only servers older than 90 days) | operator-published |
| `fresh_vpn` | 37 | vpn | Listed by the operator today, but **absent** from the same operator's list in the newest Internet Archive capture at least 14 days old (Mullvad, PIA, IVPN); NordVPN: operator `created_at` within 30 days | operator-published, dated |
| `vpn_v6` | 40 | vpn | Mullvad's published IPv6 relay addresses | operator-published (one operator) |
| `tor` | 80 | tor | Tor Project bulk exit list | operator-published |
| `proxy` | 100 | proxy | Open proxies listed as working by ≥ 2 of 3 independently maintained, checked public lists (monosans, proxifly, vakhov) on the same day | **community-listed, weaker** |
| `residential` | 150 | non_vpn | RIPE Atlas probes tagged by their volunteer hosts as home/DSL/cable/fibre (public egress address; at most 2 per ASN) | volunteer-tagged |
| `mobile_cgnat` | 100 | non_vpn | RIPE Atlas probes on LTE/4G/5G/Starlink (carrier-grade NAT egress) | volunteer-tagged |
| `residential_v6` | 60 | non_vpn | IPv6 addresses of the residential probes | volunteer-tagged |

**Build.**
- `python3 -m bench.dataset build` is deterministic (seed `20261005`). Every raw snapshot is committed in `sources/` with its URL, fetch time and SHA-256. The RIPE Atlas input is the public daily archive for 2026-10-04.
- An address present in two cohorts is dropped from both.
- A residential probe whose address also appears in any VPN, Tor or proxy source is dropped (2 cases).

**Privacy.**
- Residential and mobile addresses belong to volunteers. They are never published; the public file carries the probe id and archive date.
- `python3 -m bench.dataset materialize` rebuilds the private file from the public RIPE Atlas archive and verifies its SHA-256 against the manifest.
- Results and logs replace every dataset address with its id.

**Label time.** VPN, Tor and proxy addresses change owners. Measurements must happen within 14 days of the build date, and the report states the gap.

**Probes that do not leave from a home connection.** A volunteer tags a probe by where it stands, not by how it reaches the internet. A home or mobile probe whose public address belongs to a privacy relay network (Cloudflare WARP, Akamai's iCloud Private Relay) or to a cloud or hosting network (list in `bench/dataset.py`, networks only) is no home connection:
- From v2 such probes are left out when the home and mobile groups are drawn.
- In earlier versions they are moved to an ungraded group at evaluation: "privacy relay" or "tunnel through a data centre". The table shows who blocks them, without an accent and outside every total and rate. Letting a privacy relay in or not is a policy choice: Connection Guard's default lets WARP in, most detection services call it a VPN.

**Evidence that a probe's network serves end users** (`bench.access`, from 14 October 2026). The volunteer's tag is necessary, not sufficient. A home or mobile address counts as a real player only with evidence about its network that does not come from any detection service under test:
- The network serves end users: at least 1,000 users in APNIC's per-AS user estimates (https://stats.labs.apnic.net/aspop), or PeeringDB type "Cable/DSL/ISP".
- A network whose name or type speaks of hosting, cloud or a data centre counts only for an address range whose registry record names it a customer range (DSL, PPPoE, broadband, pool …).
- A range whose registry record names it a data-centre, hosting or colocation range never counts.
- Tunnels never count: Hurricane Electric's tunnel broker (2001:470::/32), 6to4, Teredo, and probes tagged `ipv6-tunnel`, `vm` or `hackerspace`.

The rule errs on the side of leaving a real home line out rather than letting a server in, so some small ISPs without APNIC data are left out too. New cores apply it when they are drawn. Cores built before it get an `access.json` (`python3 -m bench.dataset access-audit <week>`) that moves the items that fail it to the ungraded group "not an access network".

**Stale addresses** (`bench.freshness`). Tor exits and public proxies come and go within days, faster than the 14 days above. For every run, the start time decides which of them still count:
- A Tor exit counts only if it is on the Tor Project's exit list as published at the run start (the newest CollecTor exit-list file before it).
- A proxy counts only if it is on proxifly's list in its newest version before the run start. Every proxy of the dataset is on that list, and it is the one source list that is both updated and keeps its history. vakhov's list has not changed since February 2026, and monosans keeps no history.
- A stale address counts for no one, in either direction: flagging it is neither credited nor docked. When a table combines runs, an address stale at the start of any of them is left out for every product, so all products are counted on the same addresses.
- Each check is committed with its evidence (exit-list file, proxifly commit) in `datasets/freshness/`; `python3 -m bench.freshness <start>` repeats it. The graphic says how many addresses were left out.
- The per-run report (`report.md` of each run) still counts the dataset as labelled.

**Known limitations.**
- **Entry versus exit addresses.**
  - For WireGuard on Mullvad, IVPN and PIA, the published address is the address traffic leaves from. Surfshark host names resolve to the entry address, which usually is also the exit.
  - A product that misses an address the operator does not actually use for exit would be penalised unfairly. These rows are visible per provider.
- **Proxy cohort.**
  - Community lists can be stale. Detection on this cohort is reported separately and never pooled with the VPN cohorts.
  - Two products download some of the same lists. The *circularity table* in the report shows, per product, how many cohort members appear in the lists that product downloaded. A list may also be a MaxMind DB file (ProxyShield 3.2.0's copy of PaperStream Intel); there an address counts as listed where the product refuses it from the file alone.
- **Residential proxies are not measured in v1.** No free source publishes residential-proxy exits with verifiable ground truth, and a provider trial would require an account. The slot stays open for owner-verified endpoints.
- **RIPE Atlas hosts are not typical gamers.** They are technically inclined and over-represent Europe and fibre. False-positive rates describe these networks, not all players.
- **IPv6 VPN** is a single operator, so it says little about IPv6 VPN detection in general.

## 7. Test families and decision rules

Outcome classes (client-side, per join):

| Class | Meaning |
| --- | --- |
| `DENY_LOGIN` | disconnected before Login Success |
| `DENY_CONFIG` | disconnected during the configuration phase |
| `DENY_PLAY` | joined, then kicked within the 8 s observation window |
| `ALLOW` | still in the world after 8 s |
| `TIMEOUT` | no decision within the deadline |
| `CLOSED` | connection closed before Login Success without a disconnect message, or with the proxy's own "Timed out": no product decision (from 8 October 2026; before, `DENY_LOGIN`) |
| `ERROR` | protocol or socket failure |

`blocked` means any `DENY_*` class. *Decision time* runs from TCP connect to the disconnect (for `DENY_LOGIN`) or to Login Success.

### 7.1 Detection and false positives (Velocity)

- **Setup.** All products run at the same time behind one Velocity build, one instance each, and take the subjects in the same seeded shuffle.
- **Pacing (from 8 October 2026).** Each product walks the subjects at its own pace, so a product that decides quickly finishes sooner and a slow one does not hold the others back.
  - *Watch window.* An admitted player stays joined so that a product deciding after the join can still kick them. The first 20 subjects and every 10th one get the full 8 s. Otherwise the window is twice the latest kick after the join seen so far, at least 1.5 s; a later kick on a full-window subject widens it. A refusal at login needs no window.
  - *Interval.* 2 s between a product's subjects at first. A detection-service 429 or 5xx during its subject multiplies it by 1.5; 20 clean subjects divide it by 1.25; it stays between 1 and 10 s. Subjects with such errors are retried as before.
  - *Same answers.* Detection-service answers are recorded and replayed from the interposer's store, so a product that asks the same question later gets the answer recorded first.
  - **The other families use the same watch window,** learned per product for the whole run, so what a run learns about a product in one family carries into the next. This covers platforms, clean install, upgrade, reload, API keys, failure, Redis, and the sequential and simultaneous performance phases. Each call site keeps its own full window (8 s functional and failure, 4 s Redis, 2 s performance) for calibration and the probes. A product whose adapter declares that it decides after the join (KauriVPN) always gets the full window.
  - **What stays fixed,** because it is the measurement or a fair-use limit:
    - the 1,000-player wave at 50 a second, with its window;
    - the failure test's re-joins 2 s and 65 s after recovery;
    - the 5 s of quiet after start, which is part of the start-up figure;
    - the providers family's request spacing.
  - **Console commands** (`reload`, inspect commands) no longer wait a fixed 2 to 4 s. Once the product has printed an answer, the wait ends after a quiet spell of a quarter of that time. A command that prints nothing still gets the full time.
  - The window, interval, latest kick and time per product are in each detection result (`pacing`); the other families' values are in the run's `manifest.json` (`pacing`). `BENCH_DETECTION_PACING=fixed` restores the earlier pacing: every subject joins all products within the same second, full window, one subject per 5 s.
- **Metrics.**
  - **Detection rate** = blocked / n for `vpn`, `tor` and `proxy` cohorts.
  - **False-positive rate** = blocked / n for `non_vpn` cohorts.
  - Each rate is reported per cohort and per product with a Wilson 95 % interval.
  - `TIMEOUT`, `CLOSED` and `ERROR` stay in the denominator (counted as not blocked for detection, not counted as a false positive) and are reported separately as *undecided*.
- **Provider-side errors.** If any provider answered 429 or ≥ 500 for a subject, that subject is re-measured once, after 90 s, on freshly started instances (so product caches cannot answer). Both attempts are kept in the raw rows. The headline uses the retry.
- **Baselines.**
  - ProxyCheck is "blocked" when `proxy == "yes"`.
  - VPNAPI is "blocked" when any of `security.vpn`, `proxy`, `tor` or `relay` is true.
  - Both are queried through the same interposer. Since 13 October 2026 neither is measured in plugin runs: VPNAPI needs a key, and a keyless ProxyCheck baseline would spend the plugin's 100 lookups. The `providers` family measures both on their own.
- **One pass, as shipped (`enforce`, since 13 October 2026).** No plugin gets an API key. Some plugins limit their own keyless lookups per day (Connection Guard: 100 ProxyCheck queries, counted locally), and keyless ProxyCheck answers 100 a day per address anyway. When a limit ends lookups, the plugin decides with what it has left or admits unchecked; the detection rates over all subjects include that, as on a server with more than 100 new players a day. The pass reports the subject index from which no lookup was made.
- **Nightly, one run per plugin.** When the day's dataset version is built (00:05 UTC), every plugin of the README gets a full pass on that version in a workflow run of its own, so on a runner and egress address of its own: plugins never share a keyless quota. "Record once, serve to all" (section 5) then holds within a plugin's run; plugins measured in different runs of the same night may get answers a few hours apart. Every night is complete on its own, so the README follows the newest night.
- **Weekly, the other families.** Every Sunday the nightly job also starts performance, failure, functional and Redis for the README's plugins (named explicitly, so no unreleased candidate is in the run) and the providers family with keys. The README takes each family from its newest run, and keeps the runs of the previous overview for a family the newest 250 runs no longer contain, as long as their artifacts exist (90 days). The overview job warns when a family's newest result is older than 30 days.
- **Best configuration with keys (`optimal`, from 13 October 2026).** A fifth of the dataset a night (Monday to Friday cover the week; Saturday and Sunday repeat the first two fifths, so a week that lost a night still completes), every plugin in one run with the free keys. Splitting into fifths keeps all plugins within each key's daily quota (ProxyCheck 1,000). The week's five nights share one core; the table shows the newest complete week. It is the second detection table, beside the standard one, never merged with it.
- **Until 12 October 2026:** the headline was `proxycheck_key` (every plugin with the same free ProxyCheck key, run in nightly chunks under the key's 1,000 a day, from 12 October as a Monday-to-Friday series), with `enforce` as the capacity pass and `free_keys` as a second pass. Those results stay in their runs; the README no longer shows them.
- **Hosting addresses.** Blocking datacenter addresses is a policy choice. The dataset has no hosting cohort, so "blocks hosting" never counts as either detection or false positive.

### 7.2 Failure safety (Velocity, `enforce`)

- **Faults.** These are applied to every host in the product's `lookup_hosts`, its per-subject lookup APIs. Downloaded lists keep working, which is the realistic API outage.

  | Fault | Behaviour |
  | --- | --- |
  | `timeout` | the request is accepted and never answered |
  | `http_429` | `Retry-After: 60` |
  | `malformed` | 200 with invalid JSON |
  | `incomplete` | 200, then the connection closes mid-body |

  A `control` case without a fault runs for each product.
- **Joins.** One commercial-VPN subject, one Tor subject and one residential subject join during the fault. After the fault is cleared, the VPN subject joins again after 2 s and after 65 s, with the lookup requests of each join recorded.
- **Recorded:**
  - outcome
  - decision time
  - lookup requests per join
  - whether the process is still alive
  - product error lines
- **Pre-registered findings.** Descriptive, not a score:
  - **Hang:** decision time > 10 s, or `TIMEOUT`.
  - **Policy:** fail-open or fail-closed, compared with the product's documented policy (`documented_failure_policy` in the adapter). Neither is "wrong"; *undocumented* behaviour is the finding.
  - **Recovery delay:** the VPN subject is admitted 2 s after recovery but blocked at 65 s, although the same product blocked it in `control` (a circuit breaker or cooldown still active).
  - **Unprotected after recovery:** still admitted at 65 s. If that join made no lookup request at all, it is marked *cached*: an allow decided during the outage was stored.
  - **Retry storm:** lookup requests per join more than 3× the control.

### 7.3 Performance (Velocity, then Paper)

- **Profiles.** `enforce` (until 13 October 2026 also `free_keys`, as a separate pass). Keyless defaults can carry a product-enforced daily quota (CG counts ProxyCheck's 100 keyless queries per day locally), which ends lookups during a long test. Under template replay no request reaches a real provider, so `free_keys` removes that confound without spending quota.
- **Provider quotas.** Template replay enforces each provider's published free-tier limit (ip-api 45/min, ProxyCheck 1,000/day with key, VPNAPI 1,000/day, ipapi.is 1,000/day, freeipapi 60/min; list in `heavy.PROVIDER_QUOTAS` with sources) and answers 429 above it, as the real service would. Providers without a published limit are not limited, and the report names them. Without this, a product that fans out to many keyless services would appear to scale without limit in replay.
- **Latency model.** Lookup APIs are served from **template replay**: each product's own recorded answer for one reference residential subject, with the subject address substituted. The added latency is log-normal, median 120 ms, p95 350 ms, seeded, and identical for every product. No request about a subject leaves the container (one exception, a request shape the reference join did not produce, is recorded about the reference address; see the correction of 28 November 2026). Subjects are synthetic addresses in the /12 networks around residential cohort addresses, never inside a volunteer's own /24. Published logs mask every address that is not a dataset id.
- **Phases per round, each on a fresh instance:**

  | Phase | What happens |
  | --- | --- |
  | `cold` | 50 sequential distinct subjects |
  | `warm` | the same 50 again |
  | `stampede` | 100 simultaneous joins from **one** new address |
  | `burst` | 1,000 distinct subjects arriving open-loop at 50 per second |
  | `ramp` | the load limit, run on its own (below) |

- **Load limit (`ramp`, since 25 November 2026).** The stress test asks how a plugin copes with one fixed wave; the load limit asks at which rate it stops working. Join rates rise in steps of 10 s (25, 50, 100, 200, 400, 800 a second), each on fresh players arriving open-loop, with 60 s of rest between steps so per-minute limits reset. Once a step fails, the rate is halved between the highest rate that worked and the lowest that did not, until they are 5 a second apart (or 5 %). A step works when at least 99 % of joins get a decision, at least 99 % of players are checked (the baseline has nothing to check) and the decision p95 stays under 5 s. The no-product baseline runs first and sets the ceiling: no step goes above the rate it sustained, and a plugin that still works there is reported as at least that rate, a limit of the runner, not of the plugin. A step the client sent more slowly than asked is kept; the plugin's capacity is the rate actually sent. When even the lowest rate fails, the result is "below" that rate. One round, as its own run (`perf_phases=ramp`), weekly with the other families; the stress test is not repeated in it.
  - **Load profile.** The performance family measures how many checks a plugin sustains under load. A documented setting that stops checking under load would make it measure that setting instead, so an adapter may name a `load_profile` that switches it off for every performance phase (the stress test, the everyday joins and the load limit); the overview names the change next to each result. Only ProxyShield 3.1.0 has one: `detection.network-data.fast-admit: never` instead of `auto`, which skips the services for home networks once 20 players join within 10 s. From 3.2.0 `never` is ProxyShield's default, so `proxyshield-320` needs none. Every other family (detection, functional, failures, Redis, providers) keeps the shipped setting. Until 26 November 2026 the load profile applied to the load limit only.
- **Rounds.** 3 rounds, with the product order rotated per round. A **no-product baseline** runs in every round, so platform cost is separated from product cost.
- **Metrics.**
  - decision-time percentiles
  - **subjects checked:** distinct burst subjects a service answered about before the plugin decided on them, or that the plugin refused from its own list or cache. A product that admits players *without* checking them is fast for the wrong reason; this column makes that visible. A lookup made only after the player was let in counts as unchecked (`late_lookups`), except for plugins that decide after the join by design (KauriVPN). Until 25 November 2026 every lookup counted.
  - outcome counts, so a burst result with errors cannot win
  - lookup requests in total and per host (coalescing and caching)
  - JVM CPU seconds and peak RSS
- **Limitations.**
  - 3 rounds on a shared CI runner support statements about large differences, not about a few milliseconds. The report shows each round, not only the median.
  - The client and servers share the host.
  - Some products' behavioural rules (e.g. ProxyShield's maximum of 4 accounts per address) legitimately refuse parts of the stampede. Those refusals are reported, not penalised.

### 7.4 Redis outage (Velocity)

- **Scope.** Only products with a documented Redis option: Connection Guard (`provider.cache.type: Redis`) and ProxyShield (`storage.type: redis`). FoxGate and VPNGuard have no Redis option and are reported as not applicable, not as failures.
- **Steps.** Each step has 2 joins, one residential and one VPN subject:
  1. Redis up
  2. Redis refusing connections
  3. Redis black-holed (packets dropped)
  4. Redis restored
  5. Product started while Redis refuses
- **Recorded:** outcomes, decision times, liveness and error lines.

### 7.5 Platforms

The `enforce` profile runs on Paper, Folia, Velocity and BungeeCord with four fixed subjects (Tor, commercial VPN, residential, mobile).

- **Loads:** no load failure in the console.
- **Parity:** the same decision as on the product's other platforms for the same subjects, which receive the same recorded answers.
- **Clean shutdown:** exit code 0, JAR unchanged.

### 7.6 Release quality

- **Clean install.** The `shipped` JAR goes into an empty plugin folder. Recorded:
  - time to ready
  - data folder created
  - product error lines
  - decisions for two subjects
- **Upgrade (Paper, Velocity).**
  1. The previous release from Modrinth starts first, and one operator value is changed (a timeout field, listed per product in [`scenarios.py`](harness/bench/scenarios.py)).
  2. The JAR is swapped and the server starts again.

  Recorded: whether the value survived, error lines and decisions.
- **Invalid config reload.**
  1. A syntactically broken YAML fragment is appended to the main config.
  2. The product's own reload command runs.
  3. A fresh Tor subject and a residential subject join; then the config is restored and reloaded once more.

  Classes:
  - **kept protection** (the fresh Tor subject still blocked, residential admitted)
  - **dropped protection**
  - **crashed**

  The run also records whether an error was visible in the console.

### 7.7 Hangs and errors in every family

The harness separates **product errors** (stack traces and ERROR lines attributed to the product by logger tag or package) from fixture errors. A fixture error makes a case *not measured*, never a product failure.

### 7.8 Secret leakage (Paper, Velocity, `free_keys`)

The run starts, three subjects join, the product's inspection commands run, then a reload and one more join. Findings:

- **`console`:** a canary appears in console or log output.
- **`file`:** a canary appears in any file other than the config file it was written into (cache databases, logs, crash reports).
- **`egress_foreign_host`:** a canary was sent to a host it does not belong to.
- **`egress_plaintext`:** a canary was sent without TLS. This is reported separately because some providers only offer HTTP on free plans.

File permissions of the configured key files are reported for information. Every product stores keys in its config file, which is normal.

### 7.9 Detection services on their own (`providers`)

No plugin and no server: the harness sends every dataset address straight to each detection service and reads the answer the way the plugins do. This measures the data source, separately from any plugin's use of it.

- **Fair use.** One request per second per service (1.5 s for IP-API, whose free limit is 45 a minute), an identifying User-Agent, the service's own daily quota as a hard stop. A `429` is retried once after 60 s. Keys are used only where configured (`docs/KEYS.md`). This family is the only one that uses API keys; plugins never get one. ProxyCheck and VPNAPI get theirs with `use_keys` (ProxyCheck from `PROXYCHECK_KEY_2`, else `PROXYCHECK_KEY`).
- **Order.** Cohorts are interleaved in a seeded order (seed `20261007`) in proportion to their size. A service whose quota is smaller than the dataset therefore answers a sample with every cohort in it. The unanswered rest is `not_queried`.
- **Reading an answer.**
  - `positive`: any explicit VPN, proxy or Tor flag.
  - `negative`: all of them explicitly false.
  - `unknown`: hosting alone, or flags missing. Hosting is review evidence, never a positive, as in the plugins.
  - Errors (`rate_limited`, `http_<code>`, `timeout`, `unreadable`, `not_queried`) are reported per service.
- **Metrics per service.** Caught = `positive` / all VPN, Tor and proxy addresses. Refused = `positive` / all home and mobile addresses. Both have Wilson 95 % intervals; an unanswered address counts as neither caught nor refused. Latency p50 and p95 of answered lookups. Answers per cohort, including the hosting flag.
- **Score and order.** Every table of this family is sorted by one score:

  `score = 100 × (caught share − 3 × refused share) − 5 points per second of median time (at most 10)`, floored at 0.
  - **Refusals weigh three times a miss.** Turning a real player away costs more than letting one VPN user in, who still meets bans and other checks. At weight 1 Blackbox would lead the 7 October run, at 5 zowi; the report gives the formula so a reader can re-weight.
  - **Quota and errors are already in it.** An address a service did not answer counts as not caught, so they get no term of their own.
  - **Speed only breaks near-ties.** 270 ms costs 1.4 points, a local list nothing; a join's decision time is measured in the plugin families.
  - **Range.** The score is also computed from both Wilson bounds, giving a 95 % range. Services whose ranges overlap are not clearly apart, and the report says "leading", not "best".
- **A service that is down.** After 10 lookups in a row without any answer (timeout or network error) a service is asked nothing more in that run; the rest is `unavailable`. If more than half of its addresses got no answer, it is shown as *unavailable during this run*, with no score and no rank, because the numbers would measure the outage. The README overview then keeps its newest result from a run in which it answered, marked with that run's date, and counts it on the addresses of that run. The other services are counted on the addresses every service of the newest run was asked about, so a kept service never cuts them down to the overlap of two draws of the dataset.
- **Chains.** The answers are replayed through lookup chains: Connection Guard 0.6's shipped order (`intel, proxycheck, blackbox, zowi, ipquery, ip-api`), the same with Blackbox needing confirmation, without IP-API, and with every other keyless service in IP-API's place or directly after Blackbox.
  - The first `positive` or `negative` decides. `unknown` and errors pass to the next service.
  - `intel` checks Connection Guard Intel's published lists, fetched at the end of the run, with their `as_of` recorded: VPN and Tor decide, hosting is evidence only.
  - Each chain runs twice: with one day's quota for every service, and with services whose daily quota is below the dataset size *used up*, as on a busy server.
  - A replay is not a plugin measurement: it leaves out caching, timeouts and concurrency, which the other families measure.
- **Terms.** Each service's terms as checked on 7 October 2026 are printed next to its numbers. A good result does not make a service suitable as a default; the report says when terms are missing or restrict commercial use.
- **Connection Guard Intel** is measured as a service too (`cg-intel`): its published lists, checked locally like a plugin does, with no lookup and no quota. VPN, Tor or proxy list → `positive`; relay → `negative`; hosting alone or no list → `unknown`. The lists are fetched once at the end of the run, with their `as_of` recorded. Its VPN, Tor and proxy lists come from the same sources that label those cohorts (circularity table), so its numbers show coverage. The overview therefore shows it apart, below the ranked services, with its numbers but no score, no rank and no accent.
- **Conflict of interest.** Connection Guard's author wrote this family, and Connection Guard Intel comes from the same author; it is marked as such in every table. Its VPN and Tor lists are built from the same operator lists and Tor list that label the VPN and Tor cohorts (6, circularity), so those rows show coverage, not how well it finds unknown servers. Since 27 November 2026 the same holds for its proxy list, which reads monosans and proxifly, two of the lists the proxy cohort is drawn from (correction of 27 November).

## 8. What will and will not be claimed

**Will be claimed:**
- Measured rates per cohort with intervals.
- Observed behaviour under the stated fault, latency and outage models.
- Compatibility results on the pinned builds.

**Will not be claimed:**
- Detection rates "in the wild".
- Performance on other hardware.
- Behaviour of other versions.
- Ranking by any combined score.
- "Prevented attacks".
- Anything about residential proxies.

**Use in marketing.** A statement drawn from this benchmark must name the cohort, version, run and denominator, and link the report.

## 9. Reproducing a run

1. Check out the commit named in the report's `manifest.json`.
2. Run `dataset materialize`.
3. Run the family with the same image.

Pass the published `answers.sqlite` (interposer state) to replay a run's provider answers exactly. Without it, live providers answer, so detection results drift with the providers' data, by design.

## 10. Right of reply

**Contesting.** Product authors can open an issue or pull request against:
- their adapter: pins, profiles, `lookup_hosts`, readiness line, Redis edits
- the methodology
- a published result

- a label of the dataset: evidence that an address was not what its label says when it was measured

**What happens next.**
- A contested label goes into [`datasets/contested.json`](datasets/contested.json) with the reason, the evidence, who reported it and when. A contested address counts for no one in every table: flagging it is neither credited nor docked. The graphic says how many were left out.
- A contested profile is re-measured with both the original and the proposed configuration.
- Both results are published, with the product author's statement linked, before any "corrected" headline replaces the old one.

**Adding a product.** Add an adapter and the pins. The product must be publicly downloadable; a commercial product needs a licence that permits benchmarking.

The adapters for products without public source code are written from their published configuration files and observed behaviour. Their authors are invited to correct them.

## Corrections and changes after the first published run

- **2026-12-21, ProxyShield 3.2.0.** Its author asked in issue #25 for the current release, 3.2.0 (Modrinth, 28 November 2026, version number `3.2.0-RELEASE`). Section 2 requires the newest version, so the pin was out of date. It gets its own adapter (`proxyshield-320`), checked against the v3.2.0 source on Codeberg (tag 55e8785), so results of 3.1.0 keep their label; the nightly and the Sunday runs measure it in place of 3.1.0, and the upgrade test starts from 3.1.0. What changes for the measurement: (1) ProxyShield keeps a local copy of PaperStream Intel, its author's own service, as a MaxMind DB file (from intel.paperstream.dev, signed, refreshed every 4 h; the JAR carries a copy for the first start). A Tor, VPN or proxy entry with a score of at least 80 is refused before any service is asked. The file is recorded at start like the other lists and served identically. PaperStream Intel carries the public VPN, proxy and Tor lists and the operators' relays, so ProxyShield's results on those cohorts are circular; the circularity table now reads the file (`bench.mmdb`) and counts an address as listed where ProxyShield refuses it from the file alone. (2) Fast admit is off by default (`never`), so 3.2.0 needs no load profile (7.3). A login that finds 256 others waiting for the services (`api.max-waiting-logins`) is decided from local data at once; this is measured as shipped, like a full queue. (3) Shorter timeouts (1.5 s a request, 2.5 s in all, 1 s for home and mobile networks once PaperStream answered clean) and other default services: IPQuery on, IP-API and IPRisk off, new weights. Its optimal profile stays provisional and out of the optimal series, which is paused. The overview names it 3.2.0 and ranks a `-RELEASE` suffix as a release, not a pre-release.
- **2026-12-12, Connection Guard 0.7.0 released and measured** (tag at 481e6b6, published 10 December 2026; `connection-guard-0.7.0-all.jar`, sha256 a5881676…dd4b, as in the release's SHA256SUMS and the signed release list; adapter `connection-guard-070`). From the nightly run of 13 December the nightly and the Sunday runs measure it in place of 0.6.2; the upgrade test starts from 0.6.2. Its code is that of 0.7.0-rc.3, which was measured in every family against 0.6.2 before the release (entries of 4, 6 and 9 December): compared entry by entry, the release JAR differs from rc.3 only in its version strings. The adapter is 0.6.2's: no key the profiles set changed and the data folders are the same. New in 0.7.0 and not active here: Player Intelligence and its contributions need a linked Cloud (api.connectionguard.net stays blocked as telemetry for every product); the update check reads the signed release list from intel.connectionguard.net and only notifies by default. As for 0.6.2, each family shows the previous release under its own name until it has a 0.7.0 result; 0.6.2's results stay in their runs.
- **2026-12-11, VPNDetection in `providers`** (owner decision). Its operator proposed it as a Connection Guard provider (connection-guard#135); the owner created a free key (`PROVIDER_KEY_VPNDETECTION`, 50,000 lookups a month, docs/KEYS.md). It is asked once a second like the other services, with the key in the `Authorization` header. Reading: `is_vpn` or `is_tor` → `positive`; both false → `negative`. Its free answers carry no proxy flag at all (the proxy kinds and `is_hosting` come with paid plans and are absent, not false), so a missing proxy flag counts as no proxy, as in Connection Guard's documented custom-service example; with a paid key, any proxy kind is `positive` and `is_hosting` alone `unknown`. `is_relay` is no VPN flag; relay addresses are ungraded anyway (6). VPNDetection states that it keeps every request with the address looked up for 13 months; this family sends only dataset addresses, the same as to every other service.
- **2026-12-09, Connection Guard 0.7.0-rc.3 measured before the 0.7.0 release** (master 78fca58, Build run 48420115304; JAR sha256 6254ed2e…aeb0, adapter `connection-guard-candidate`). rc.2 passed its benchmark, but the release qualification found that it did not start on BungeeCord and Waterfall after an upgrade from 0.6.x (a message file of 0.6 has a list where 0.7 reads a section). rc.3 fixes that in the BungeeCord message parser (plugin PR #137); nothing else in the JAR changed. Measured again in every family against 0.6.2, like rc.2. Not a public product and never in the README overview.
- **2026-12-06, Connection Guard 0.7.0-rc.2 measured before the 0.7.0 release** (master fc0e016, Build run 47654005268; JAR sha256 372f839a…1365c, adapter `connection-guard-candidate`). rc.1 was not released: its performance run showed a longer start and one Paper round with 66 logins admitted unchecked. rc.2 fixes both in the plugin: a restart no longer asks the Cloud inside the quiet window, the Velocity status line follows the listener's bind, and lookup work beyond a full queue waits for a worker within the login's deadline. Two performance pre-checks on branch `precheck/0.7.0-rc.2` (runs 47536733041 and 47566858285, the second with this exact JAR) preceded the merge. As for rc.1: functional, failure, Redis and performance (three rounds, Paper and Velocity) run for the candidate, performance next to `connection-guard-062`; detection runs it together with `connection-guard-062` on one dataset day. Never in the README overview.
- **2026-12-06, Connection Guard Intel shown apart from the ranked services** (owner decision). Intel led the table "Detection services on their own" with a score of 100, while its lists come from the same operator lists, Tor list and proxy lists that label the addresses. The note under the table said so, but the row still took first place and the accent. Intel now stands below the ranked services under "Not ranked", with its counts but no score and no accent; the best values of each column are marked among the other services only. Its measurement is unchanged.
- **2026-12-06, a service kept from an earlier run no longer shrinks the services table.** In the weekly `providers` run of 6 December (47622414990) funkemunky and ip-check.net answered nothing, so the overview kept their results from 29 November (46236955369), as above. That run had asked about another draw of the dataset (698 addresses, the VPN cohorts still from 5 operators), and the overview counted every service only on the addresses all of them had been asked about: 206 of 829 (66 VPN, Tor and proxy addresses, 140 home and mobile). The table was smaller and, for most services, kinder than the measurement: ipapi.is showed 66 of 66 caught and a score of 99.8, against 492 of 520 and 91.5 on the whole run. The overview now counts each service together with the other services of its own run, so the table shows 827 addresses (520 and 307) and the two kept services their 29 November result on 696. Nothing was measured again; only the counting changed.
- **2026-12-04, Connection Guard 0.7.0-rc.1 measured before the 0.7.0 release** (master 2b3f498, Build run 47231857691; JAR sha256 6788238e…d4c5e7, adapter `connection-guard-candidate`). From 0.7.0 every Connection Guard release is a release candidate measured in every family against the last release before it ships (the plugin's `docs/RELEASING.md`); this is the first. Functional, failure, Redis and performance (three rounds, Paper and Velocity) run for the candidate, detection runs it together with `connection-guard-062` on one dataset day. The adapter is 0.6.2's: no key the profiles set changed and the data folders are the same. New in 0.7.0 and not active here: Player Intelligence and its contributions need a linked cloud (api.connectionguard.net is blocked as telemetry for every product); the update check reads the signed release list from intel.connectionguard.net and only notifies. The candidate stays out of the README overview; 0.6.2 stays the shown release until 0.7.0 is published.
- **2026-11-29, Intel's own-service note corrected; Intel refreshes Tor and proxies hourly.** The note under "Detection services on their own" and section 7.9 still said that Intel's proxy list uses none of the proxy cohort's sources. That was no longer true from 27 November (correction below): the proxy rows of Connection Guard Intel show coverage, like its VPN and Tor rows. From 29 November Intel also rebuilds `tor.txt` and `proxy.txt` every hour, on top of its daily build (connection-guard-intel#10). Both the providers family and the plugin runs download Intel at the start of a run, so they see lists at most about an hour old. Connection Guard 0.6.2 downloads them every 24 hours by default (`update-hours`), so a server that has run for a day can hold lists up to a day older than the benchmark's. The same holds for every product that downloads lists: the benchmark measures it with the lists of the moment the run starts.
- **2026-11-28, FoxGate's load limit unanswered in part: request shapes without a template.** FoxGate 1.2.0-pre12 was missing from the load limit. Both of its ramps (runs 45508280763 and 46127746378) left about 40 % of its marvinmc.dev requests unanswered (147 of 377 at 25 joins a second), so every step had `template_misses` and the round was left out, as the 13 October correction requires. FoxGate asks marvinmc about 1.6 times per player, also in the stress tests of 22 November, which had no unanswered request in any of their six rounds. The likely cause: the extra request does not come on every join, and when the one reference join did not produce it, its request shape had no template, so every later request of that shape got "no recorded answer". The harness now records such a shape when it first appears: the same request, about the reference address instead of the player, goes once to the live service, and its answer becomes the template for that shape. The request that triggers it waits for the live answer instead of the latency model; requests of the same shape arriving meanwhile wait for it too. A shape is tried at most three times per rule set, 20 s apart, with an 8 s timeout. A request that names the player anywhere else (a header, a second address) is never forwarded and stays unanswered. Each step and phase now publishes `template_recorded` (requests answered this way) and `template_miss_shapes` (the requests still unanswered, with the player's address replaced by `{IP}` and any other address by `{ADDR}`). A round with any unanswered request stays out of the overview.
- **2026-11-28, optimal series paused** (owner decision, until further notice). The table "Detection, best configuration with free keys" is no longer drawn, and the nightly keyed runs of the `optimal` profile no longer start. No series had been complete since 8 November, so the table was already empty; Connection Guard 0.6.2's first complete series would have filled it with Connection Guard alone. The profiles and every earlier result stay in the adapters and run artifacts. The weekly `providers` family still runs with keys.
- **2026-11-28, VPN cohorts from 25 operators instead of 5** (from core 2026-W49, owner decision). Until now `commercial_vpn` came from five operators' lists. A plugin that reads those five lists reached the whole cohort without detecting anything else, so the cohort measured whether a plugin has those lists rather than how well it recognises VPNs. It now draws from 25 operators, 10 each (section 6, v2). Every source is still the operator's own data, or for operators without a public list gluetun's copy of it, never a detection service. Connection Guard Intel reads all 25 operators, so its result on this cohort stays circular (circularity table). A sampled check on 28 November found no address in a relay network; the addresses that no Intel list contained all sat in hosting networks. Results on cores before W49 keep their five-operator cohort; tables compare plugins on one core as before.
- **2026-11-28, Connection Guard 0.6.2 released and measured** (tag at 74f76c6, JAR sha256 74839b26…4783, as in the release's SHA256SUMS; adapter `connection-guard-062`). The nightly runs measure it in place of 0.6.1. The upgrade test starts from 0.6.1. What changes for the measurement: Intel's relay, hosting and P2P lists count as VPN by default (`relay: VPN`, `hosting: BLOCK`, `p2p: VPN`), also on installations upgraded from 0.6.1; new files let the next detection service join after 300 ms (`hedge-ms`). The circularity table includes `relay.txt`, `hosting.txt` and `p2p.txt` for it. The README overview no longer waits for every family: each family shows the newest version it has a result for (owner decision), so a family 0.6.2 has not reached yet still shows 0.6.1, under its own name. This applies to every plugin. 0.6.1's results stay in their runs.
- **2026-11-27, Connection Guard Intel uses two of the proxy cohort's source lists.** From 27 November 2026 Intel's `proxy.txt` includes monosans and proxifly, two of the three lists the proxy cohort is drawn from (section 6). This is the author's own product decision: the lists stay out of a product only to keep a benchmark clean, which would weaken the product. Connection Guard 0.6.1 and later read `proxy.txt`, so their proxy detection is circular from then on, as ProxyShield 3.1.0's already was (it downloads monosans itself). The circularity table now includes `proxy.txt` for Connection Guard. Proxy results are reported per cohort and never pooled with the VPN cohorts (section 6, proxy cohort).
- **2026-11-26, ProxyShield's stress test without fast admit.** The load profile (7.3) now applies to the whole performance family, not only to the load limit (owner decision). As shipped, ProxyShield 3.1.0 left 608 of 1,000 stress-test players unchecked because its fast admit lets home networks in without asking once 20 players join within 10 s; that measured the rule, not whether the plugin can check a wave. The stress test now runs with `fast-admit: never`, and the overview says so next to the result. Results from earlier runs keep their recorded `profile`; the overview shows the note only for runs with the load profile.
- **2026-11-25, load limit, and late lookups no longer count as checks.** The performance family gets a load limit (7.3): the join rate at which a plugin stops deciding, stops checking or gets slow. Investigating the first ramp turned up two things. VPNGuard 1.2.0 queues its lookups at one a second and lets a player in unchecked after 10 s in the queue, but leaves the lookup in the queue; after a wave of 250 joins it spent the following minutes asking about players it had already let in, and checked none of the new ones (0 of 30 at 3 joins a second, against 19 of 30 on a fresh instance). Those late lookups counted as checks, so "subjects checked" now counts only answers that came before the decision. The stress-test numbers of plugins that ask late go down with it. ProxyShield 3.1.0 skips its services for home networks once 20 players join within 10 s (`fast-admit: auto`, its documented default); in the stress test that leaves 608 of 1,000 players unchecked, identically in every round, and stays measured as shipped. For the load limit only, its adapter switches the rule off (7.3, load profile; owner decision), so the result shows how many checks it sustains.

- **2026-11-22, families missing from the overview.** From 8 to 13 November the overview lost Redis, providers, functional, failure and performance one after another. Those families ran only by hand, last in October, and `bench.latest` read only the newest 250 runs, which by then were all nightly detection runs. Nothing was wrong with the results; they were out of reach. The families were re-run on 22 November, run weekly from now on (7.1), and the overview keeps the runs it used before. In the same weeks the optimal series stopped: FoxGate 1.2.0-pre10 did not load with its optimal edits (an `SHA256 mismatch` of a library it downloads at start), and the whole run aborted. A product that does not load is now tried once more on a fresh copy and then left out of that run, recorded as `not_loaded` in the result, while the other products are measured.
- **2026-11-22, FoxGate 1.2.0-pre12.** The benchmark still ran 1.2.0-pre10, although pre12 has been the newest Modrinth release since 18 October; section 2 requires the newest version. pre12 gets its own adapter (`foxgate-pre12`), so results of pre10 keep their label. Its shipped defaults changed: seven of the twelve keyless services are off (IP-API, ip-check.net, ipapi.is, IPQuery, iprisk, Negativity, rayzs.de), zowi is asked in its security-only mode and ProxyCheck through API v3. Its optimal profile switches the seven back on and is otherwise carried over from pre10, until it is re-derived from the next `providers` run. On 13, 17 and 18 November pre10 did not start in the nightly optimal run (a library it downloads at start failed its own SHA-256 check from a fallback mirror), which stopped the whole run; no optimal series has been complete since 8 November.
- **2026-11-22, ProxyShield 3.1.0.** Its author pointed out in issue #1 that the benchmark still ran 2.5.1, although 3.1.0 is the newest Modrinth release. Section 2 requires the newest version, so the pin was out of date. 3.1.0 is one universal JAR for every platform and gets its own adapter (`proxyshield-310`), so results of 2.5.1 keep their label. Its default services changed: PaperStream Intel, run by ProxyShield's author, comes first; IPQuery, ipapi.is and FreeIPAPI are no longer on by default. PaperStream Intel is handled like zowi and Connection Guard Intel, the other author-run services: recorded once and served identically to every product. Its relay list and ASN feed are recorded at start like the other lists. 3.1.0 also checks Hangar and Codeberg for updates; both hosts are blocked like every other update check. 3.1.0's optimal profile is carried over from 2.5.1 and still has to be re-derived from a `providers` run that includes PaperStream; until then ProxyShield is left out of the optimal table.
- **2026-10-14, home and mobile probes need evidence about their network.** A volunteer's `home` tag says where a probe stands, not which network its address belongs to. A check of single addresses found probes tagged `home` behind IPv6 tunnels (Hurricane Electric, via a Sofia data centre, via a Dutch hosting provider), at HZ Hosting, in a VM at a Swedish hosting provider and in IMAQLIQ's data-centre network. Detection services that flag such addresses were docked for it. From now on an address counts as a real player only with independent evidence that its network serves end users (section 6, "Evidence that a probe's network serves end users"). In this week's core (2026-W42), 33 of 310 home and mobile items fail the check and move to the ungraded group "not an access network": 17 without evidence of end users, 10 tunnels, 5 hackerspaces, 1 VM and 1 hosting network. False-positive counts of every plugin and service change with it. The same day, the RIPE Atlas archive came back as 239 MB of invalid JSON; JSON snapshots are now checked before they are cached.
- **2026-10-14, zowi measured in its security-only mode.** The `providers` family asks zowi with `feature=security`, which its operator introduced for detection. The answer carries the same `security` block (VPN, proxy, Tor, hosting) without geolocation, AS and RDAP data, which the verdict never used. In a check from Europe (40 lookups per mode, each with a different VPN or Tor address), the median answer took 169 ms instead of 828 ms (90th percentile 250 ms instead of 2,982 ms). An empty request took 166 ms, so the rest is distance to the server. The security block was identical in both modes for 12 of 12 addresses. Earlier zowi results stay in their runs. Plugins are measured with the requests they make themselves; Connection Guard switches with its next release.
- **2026-10-13, a service left unanswered in the speed simulation.** In performance run 38413895190, Connection Guard 0.6.1 checked 128 of 1,000 stress-test players in the median round, against 1,000 before. The cause was the harness. Before measuring, it records one real answer per detection service as the template of the simulation. IPQuery, fourth in 0.6.1's order, failed that one live request in four of six rounds, so every simulated IPQuery request went unanswered. Connection Guard counted those as service errors and, with zowi and Blackbox at their local per-minute limits, let the rest of the wave in unchecked. In the two rounds with an IPQuery template it checked all 1,000.
  The harness now tries each service's reference up to three times. Every simulated request without an answer is counted per round (`template_misses`), and a round with any such request is left out of the overview. The speed tests are measured again.
- **2026-10-13, Jarvis AntiVPN held back from the overview; real licence key and realistic player names.** Jarvis's first standard run (38410963867) refused 52-75 % of every cohort alike: 59 % of home players and 59 % of Tor exits. That is not a detection result, and three faults on our side explain it at least in part:
  - *Canary key.* The configuration held a canary that the interposer swapped for the real key on the wire. Jarvis also uses the key locally, so the backend rejected its live channel (HTTP 401), its ban-list signatures failed, and its circuit breaker opened 35 times.
  - *Verdicts lost.* In the JarvisGuard panel, players were listed as blocked whom the server had let in; the plugin lets a player in when the backend's answer does not arrive. Part of the measured admissions were therefore failures, not decisions.
  - *Player names.* The benchmark named players `<product prefix><six digits>` (e.g. `jarvis000943`). Jarvis judges names, and its panel marked them as suspicious.
  The run is not used. Jarvis stays out of the README overview (adapter `withheld`) until a run with the fixes below is checked against the panel. The licence key now goes into the configuration as itself, masked in every result. Every plugin's players now get realistic names (an adjective and a noun, sometimes two digits, in no recognisable order, starting elsewhere each day). No other plugin reads names, so their results are unaffected.
- **2026-10-13, Jarvis AntiVPN added** (owner request), 0.5.26 from Modrinth, with the licence key of a free JarvisGuard account in every run (section 2, "Licence keys"). It joins the nightly standard runs and the optimal series; its optimal profile equals enforce, since its settings live in the panel.

- **2026-10-13, Connection Guard 0.6.1 released** (tag at 004d505, JAR sha256 c7eb9714…0446, as in the release's SHA256SUMS). Its plugin code is that of 46821a2 / a536f7a measured before; between them only the version, documentation and one test changed. The 0.6.1 column now pins the release JAR; runs on 46821a2 stay valid for it.

- **2026-10-13, Connection Guard 0.6.1 measured at its release code** (master a536f7a, same tree as 46821a2; JAR sha256 bbab24ed…12eb). The README's Connection Guard column moves from 76665cc to it; every family that feeds the graphic is measured again. Its acceptance as a candidate: detection 363/364 caught and 2/310 refused (76665cc: 4), all failure, Redis, platform, install and upgrade checks passed, same-run performance equal to 76665cc.

- **2026-10-13, a second run with each plugin's best configuration and free keys** (owner decision). The standard run stays as shipped and keyless. Beside it, the `optimal` profile (section 4) runs nightly in fifths, all plugins in one keyed run, and gets its own detection table. Keys reach plugins only in a detection run of that profile alone; every other plugin run drops them (section 5). Clean installs now record the configuration files a product writes on its first start, the basis for these choices.

- **2026-10-13, Connection Guard candidate re-pinned at PR #92 head 46821a2** (JAR sha256 bbab24ed…12eb). The head adds dashboard-managed provider order; the order and defaults are those of 0b4757c, measured first.
- **2026-10-13, Connection Guard candidate re-pinned at PR #92 head 0b4757c** (JAR sha256 9a7b2604…13ff, adapter `connection-guard-candidate`). The new-install order is Intel, zowi, Blackbox (confirmed), IPQuery, with ProxyCheck off. It is measured against 0.6.1 (76665cc) before release. The adapter is now `pre_release`: it never enters the README overview, also not when it has the same version number as the shown 0.6.1 build.

- **2026-10-13, AdvancedAntiVPN's other services in `providers`** (owner request): GetIPIntel (contact e-mail, 500 a day; positive at 0.99 or more, negative below 0.90, the operator's own reading), IPHunter (free key; block 1 positive, as IPHub) and IPQualityScore (free key, 5,000 a month; AdvancedAntiVPN's shipped settings; a VPN, proxy or Tor flag is positive). Each is skipped until its key or contact is set (docs/KEYS.md).

- **2026-10-13, no API keys for plugins** (owner decision). Keys are used only for the detection services measured on their own (`providers`, 7.9).
  - Plugin runs drop any key before the interposer starts, and the workflow passes keys only to the `providers` family. Keyless ProxyCheck requests no longer get the free key attached (section 5).
  - Detection runs nightly, as shipped (`enforce`), the full dataset, one workflow run per plugin, started when the day's dataset version is built. The keyed Monday-to-Friday series ends after two nights (12 and 13 October).
  - The README shows plugins only from runs without a key. Measured again without one: every plugin's detection, and FoxGate's, ProxyShield's and VPNGuard's functional and failure results (runs 37540302788 and 37593590733 had keys configured). Performance (template replay, no real provider) and the other results already came from runs without keys.
  - Plugins that ask ProxyCheck without a key get its 100 answers a day; the graphic says so under the detection table.

- **2026-10-07, FoxGate adapter: `api.zowi.gay` was missing from `lookup_hosts`.** FoxGate asks it once per player address. Connection Guard's adapter listed the same host; FoxGate's did not.
  - *Performance* (run 37540317765): FoxGate's zowi lookups went to the live service instead of the simulated one, about 1,000 synthetic addresses at 50 a second, while every other service ran at the simulated latency. FoxGate's performance numbers of that run are not comparable.
  - *Failure* (run 37540309049): the host was not faulted, so FoxGate kept one working service.
  - *Detection*: outcomes are unaffected (every lookup is live there); its lookup counts left zowi out.
  - Found while checking a question from FoxGate's author about `central.zowi.gay/tors`, which was fetched normally (HTTP 200).
  - Fixed in the adapter. Both families now stop with an error when a product asks an unlisted host about a subject (docs/ADAPTERS.md). Re-run: failure 37593590733, performance 37593586654. In the failure re-run FoxGate refused the VPN subject in all five fault cases.
- **2026-10-07, KauriVPN added** (Modrinth, Apache-2.0). It enforces out of the box and asks only its author's own service (funkemunky.cc, 20,000 free queries); it has no ProxyCheck or VPNAPI key fields, so `proxycheck_key` and `free_keys` measure it as `enforce`. The keyed detection chunks of 7-10 October keep the five products they started with; KauriVPN joins the next keyed series.
- **2026-10-07, AdvancedAntiVPN added** (SpigotMC, paid, bought at the listed price; see "Bought products" in section 2).
  - As shipped every service is off, so it blocks nobody.
  - `enforce` switches on the three services its config offers without a key (IP-API, ProxyCheck, VPNAPI) and keeps the default vote of 2.
  - Folia is not advertised; the Folia row records whether it loads.
- **2026-10-07, KauriVPN on Folia:** 1.10.1.2 throws while enabling (it schedules with the Bukkit scheduler, which Folia refuses) and then admits everyone. The platform check now counts "Error occurred while enabling" as a load failure; before, it only looked for "Could not load plugin".
  - It joins KauriVPN and the Connection Guard 0.6.1 candidate in a second keyed detection series: three nightly chunks, 11 to 13 October. The keyless `enforce` pass is not run for it, because the published one attached the free key to keyless ProxyCheck requests and AdvancedAntiVPN would then need more than one day's quota.
- **2026-10-07, Connection Guard 0.6.1 candidate** (PR #84 head feffbfb, product `connection-guard-061`). It is measured against 0.6.0 before release. From 7 October evening the README overview shows it as "Connection Guard v0.6.1" in place of 0.6.0, once every family had measured it (owner decision); 0.6.0's results stay in their runs.
- **2026-10-07, player accounts.** The benchmark's players have no Mojang accounts. KauriVPN resolves each name online on BungeeCord, got Mojang's 404 and admitted everyone. A real player's name always resolves. Mojang's name lookup (`api.mojang.com/users/profiles/minecraft/<name>`) now gets, for every product, the answer an existing account gives, with the name's offline-mode UUID. No other Mojang request is affected.
- **2026-10-07, README overview per product.** The graphic takes every product's newest complete result per family. A run with only newly added products no longer replaces the others. Detection shows the keyed profile only once every shown product has it. The date line gives the span of the runs shown (first start to last end); before, it showed the oldest start date only.
- **2026-10-08, adaptive pacing in every family** (7.1). The learned watch window and the answer-based command wait apply to all families, not only detection. Load shapes, recovery delays and the start-up quiet window are unchanged.
- **2026-10-08, adaptive detection pacing** (7.1). Every subject used to wait for the slowest product and gave every admitted player 8 s, so a full pass took 80-90 minutes even for products that decide at login. Products now walk the subjects on their own, with a learned watch window and an interval that backs off on detection-service errors. Earlier runs used the fixed pacing.
- **2026-10-08, Connection Guard 0.6.1 candidate re-pinned at master 76665cc** (JAR sha256 3d7b4134…0aa6). It adds the everyday-joins speed work (#86) and the competitor migrations (#85) to the feffbfb candidate. The JAR calls itself 0.6.2-SNAPSHOT; the maintainer confirmed that is a naming error and the code is 0.6.1. Every family that feeds the graphic is measured again for this build; the feffbfb runs stay in the history.
- **2026-10-08, relay and data-centre probes, contested addresses** (owner decision, after zowi's author checked the two home addresses zowi flagged). In v1, two home probes leave through Cloudflare WARP and one mobile probe through a Vultr server; they move to the ungraded groups (section 6). The other flagged home address is also a MysteriumVPN exit, last seen six hours before the run; it is the first entry of `datasets/contested.json` (section 10). zowi has no false flag left in the run of 7 October.
- **2026-10-08, a login the proxy cuts off is no refusal.** Velocity closes a login after its 30 s read timeout without a disconnect message. The client recorded that as `DENY_LOGIN`, the class of a product's refusal. Detection is unaffected (every refusal there carries the product's own message), but in the 1,000-player wave FoxGate's 845 and AdvancedAntiVPN's 520 "refused" home players were most likely cut off by the proxy, not refused by the product. Such logins are now `CLOSED`, undecided; the graphic says how many wave players were cut off. Performance is re-measured with every plugin in one run.
- **2026-10-08, dataset v2: daily Tor exits and proxies, weekly core** (owner decision). See "Versions and cadence" in section 6. The 11 to 13 October keyed series is replaced by the weekly series; KauriVPN, AdvancedAntiVPN and the Connection Guard 0.6.1 candidate already have complete keyed runs on v1.
- **2026-10-08, stale Tor exits and proxies no longer count** (owner decision, after a question from zowi's author). A Tor Project check of the four Tor exits zowi "missed" showed that all four had left the Tor network before the run (last seen 3 to 5 October). Of the 80 Tor exits, 16 to 19 were gone by the runs of 7 October; of the 100 proxies, 10 to 13 were no longer on proxifly's list. Services and plugins that still flagged them were credited, up-to-date ones docked. See "Stale addresses" in section 6.
  - The proxy check also found that vakhov's list, one of the three proxy sources, has not changed since February 2026. 61 proxies were in the dataset through proxifly and vakhov; the freshness check now relies on proxifly alone.
- **2026-10-08, overview missed older results.** `bench.latest` read only the 60 newest runs. On 8 October that dropped FoxGate's, ProxyShield's and VPNGuard's only failure results out of the README graphic for one redraw. It now pages through all runs. The keyed detection profile is chosen by the plugins the graphic shows (newest version each), so an older version without a keyed run does not hold it back.
- **2026-10-08, true- and false-flag rates for the detection services** (owner request): two columns in the services table, the share of all 382 bad and all 310 good addresses answered positive. An address a service did not answer counts as not flagged, as in the counts; a service with no answer at all shows –.
- **2026-10-08, true- and false-flag rates in the graphic** (owner request). Under the detection table: the share of the addresses that should be blocked and were (true flags), and the share of home and mobile players refused (false flags), per plugin. Same accent rules as the totals.
- **2026-10-08, times under 10 ms with one decimal.** The graphic rounded the repeat join to whole milliseconds, so Connection Guard's 2.0 ms and VPNGuard's 1.6 ms both read "2 ms" while only VPNGuard's was marked best. Times under 10 ms now show one decimal, and the accent goes to every cell that shows the best value.
- **2026-10-08, ProxyCheck with a key in the `providers` family.** It used to ask ProxyCheck without a key, because the one key's daily quota belonged to the nightly detection chunks. A manual `use_keys` run with `PROXYCHECK_KEY_2` set now sends that second key; the table's key column says so.
  - The first such run (37694353463) still asked keylessly: the switch was set on the runner but not passed into the container. Fixed, with a test that every variable of the run step reaches the container.
- **2026-10-07, AdvancedAntiVPN's keyless detection** (owner decision). It was measured in a run of its own, without the free ProxyCheck key the published `enforce` run attached to keyless ProxyCheck requests: the key's daily quota belongs to the nightly chunks until 10 October.
  - AdvancedAntiVPN asks ProxyCheck, VPNAPI and IP-API and needs two of them to agree. Without a key, ProxyCheck and VPNAPI answer 100 times a day each, so after about 100 players only IP-API answers, the vote cannot be reached, and it admits unchecked. That is its behaviour on a real server without keys, but a condition the other plugins did not have.
  - The graphic says so under the detection table. On 13 October the keyed series replaces it.
  - The same note applies to the Connection Guard 0.6.1 candidate's detection run. 0.6 limits its own keyless ProxyCheck use to 100 a day anyway and continues with its other sources, so for it the difference is small.
- **2026-10-07, the one refusal in Connection Guard 0.6's wave.** In every round Connection Guard 0.6.0 and 0.6.1 refused exactly one of the 1,000 wave players and looked up 999. The wave's addresses are random addresses in the /12 networks around the home cohort. One of them (`synthetic-0878`) lies in a /24 that Connection Guard Intel lists as VPN, so 0.6 refuses it from its local list without a request; 0.5.1 has no Intel and admits it. 11 more lie only in hosting ranges, which decide nothing. The refusal is correct, and the address set stays as it is, so rounds and runs remain comparable. The graphic's "checked" meant players with a detection-service request; it now says "looked up". From outside, a refusal from a local list cannot be told apart from one made because a queue overflowed (FoxGate refuses most of the wave unlooked), so local decisions are not added to it.
- **2026-10-07, KauriVPN decides after the join.** It lets every player in and checks afterwards. In detection, 393 of its 395 refusals were kicks of a player already on the server (`DENY_PLAY`). Its join times (single join, the 1,000-player wave, home login during an outage) are therefore the time until it lets a player in, not until it decides. The wave also counted all 1,000 players as admitted, although Kauri looked up 770 of them. The graphic shows "after join" for these values and never marks them best, and the detection table says that its blocks are kicks (adapter `decides_after_join`).
- **2026-10-07, zowi unreachable.** From about 13:20 UTC `api.zowi.gay` answered nothing, from GitHub's runners and from elsewhere; `central.zowi.gay` still answered. A provider run then waited 8 s for each of zowi's 692 addresses. Down services are now stopped after 10 timeouts and shown as unavailable, not as missing every address.
- **2026-10-07, provider score.** The provider tables were sorted by two different rules: the report by caught − 5 × refused (counts), the graphic by shares with weight 3. Neither said so. Both now use the score of 7.9, shown as its own column.
- **2026-10-07, Connection Guard Intel proxy list from all twelve maintainers' lists** (owner decision, whatever the licence). The rule stays: two independent maintainers must list an address. On the lists of 7 October it lists 68 of the 100 proxy-cohort addresses, up from 17 with the MIT lists only, and no home or mobile address. The cohort's three source lists are still not used.
- **2026-10-07, keys in manual runs.** Every family attaches the free ProxyCheck key to keyless ProxyCheck requests. A manual run now receives the keys only with `use_keys`; the nightly chunks always do. This protects the one key's daily quota.
- **2026-10-07, family `providers`** (7.9): every detection service on its own, Connection Guard Intel among them (marked as the author's project), and replays of lookup chains, including the planned Connection Guard 0.6.1 chain.
- **2026-10-07, overview graphic** at the end of every run and at the top of the README: the newest complete result of every family, the newest pinned version of each plugin, the accent on the best value of each row.

## Changes before the first published run

- **2026-10-07, published run for Connection Guard 0.6.0.** Candidate c4b67eb (JAR sha256 8ba9534a…c2b2) against stable 0.5.1 (previously 0.5.0) and the current FoxGate, ProxyShield and VPNGuard releases. The keyed detection profile runs in four nightly chunks from 7 to 10 October 2026, one per UTC day, so one free ProxyCheck key covers every product.
- **2026-10-06, private CI artifacts encrypted.** Before the repository went public, unmasked results, egress logs and recorded provider answers were uploaded as plain workflow artifacts. They are now encrypted with a repository secret (docs/KEYS.md), and the earlier ones were deleted.
- **2026-10-06, performance templates for failover chains.** A product that asks its services one after another only asks a fallback when the services before it fail, so the single reference join recorded the first service only and every fallback request in template replay got "no recorded answer". The reference is now recorded on a throwaway instance once normally and once per still unrecorded lookup host with the other hosts answering 503; each host replays its own reference answer. Products that ask all services at once are unaffected. Burst results of failover products measured before this change are not valid.
- 2026-10-05: performance template replay now emulates published provider quotas (429 above the free limit). The first trial burst replayed unlimited answers for every product except Connection Guard, which enforces its own quota mirror, so the comparison was unequal.

- 2026-10-05: detection gets a `proxycheck_key` headline pass. The first full `enforce` pass showed Connection Guard's shipped 100/day keyless ProxyCheck budget ending lookups after subject ~100 (logged `BUDGET_EXHAUSTED`, then fail-open). That is reported as a capacity finding of the shipped configuration and kept separate from detection quality. Every product receives the same key through its own documented field.

- 2026-10-05: performance adds the *subjects checked* metric and a `free_keys` pass, after the first Velocity trial showed CG's local keyless ProxyCheck budget ending lookups mid-burst. Synthetic subjects no longer come from volunteers' /24 networks, and published logs mask all non-dataset addresses.

- 2026-10-05: conditional list requests. A trial run served a recorded `304 Not Modified` to a fresh ProxyShield install without a cached copy, which disabled its list detection (fixture defect, not product behaviour). Conditional headers are now stripped and 304 answers are never recorded. Affected trial results are discarded.

- 2026-10-05: failure safety now re-joins the VPN subject at 2 s **and** 65 s after recovery. The first trial run could not tell a circuit-breaker cooldown from a cached allow; the single "poisoned cache" finding was split into *recovery delay* and *unprotected after recovery (cached)*. This change was made after seeing trial data and before any result was published.
