# Anti-VPN plugins, measured.

*Published run · 24 November – 5 December 2026 · Velocity*

6 unmodified plugins on the same server, with the same players and the same simulated detection services.

The same numbers as the [overview graphic](overview-dark.png), redrawn after each run. Bold marks the best value in each row.

## Stress test: 1,000 players join in 20 seconds

*Velocity · median of 3 rounds* · Players checked, by a detection service or the plugin's own list. Unchecked players got in without an answer or were cut off. Higher is better. Cut off: closed by the proxy after 30 s.

| Plugin | Result | Detail |
| --- | ---: | --- |
| Connection Guard v0.6.2 | **1,000 of 1,000** | decided within 691 ms |
| FoxGate 1.2.0-pre12 | 913 of 1,000 | decided within 1.2 s · 87 unchecked |
| ProxyShield 3.1.0 | 736 of 1,000 | decided within 1.6 s · 264 unchecked · fast admit off (shipped: skips home networks in waves) |
| VPNGuard 1.2.0 | 10 of 1,000 | decided within 11.2 s · 990 unchecked |
| KauriVPN 1.10.1.1 | after join | lets everyone in, kicks later |
| AdvancedAntiVPN 2.31.8 | 470 of 1,000 | decided within 27.3 s · 530 unchecked · 535 cut off |

## Everyday joins

Same simulated services, same delays and free-tier limits for every plugin.

|   | Connection Guard v0.6.2 | FoxGate 1.2.0-pre12 | ProxyShield 3.1.0 | VPNGuard 1.2.0 | KauriVPN 1.10.1.1 | AdvancedAntiVPN 2.31.8 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Single join, p95 | 289 ms | 632 ms | 990 ms | **287 ms** | after join | 416 ms |
| Repeat join, p50 | 2.3 ms | 303 ms | **1.5 ms** | **1.5 ms** | after join | 3.1 ms |
| Lookups, 100 same-IP joins | **1** | 6 | 2 | **1** | 2 | 300 |
| Players checked in the stress test | **1,000** | 913 | 736 | 10 | 392 | 470 |
| Start-up | 6.4 s | 7.6 s | 16.1 s | 6.3 s | **6.2 s** | 6.8 s |

## Load limit: joins a second until checks fail

*Velocity · 1 round* · Rising join rates, 10 s each, fresh players, 60 s rest; then halving to within 5/s. A rate works when 99 % get a decision, 99 % are checked and p95 stays under 5 s. Higher is better.

| Plugin | Result | Detail |
| --- | ---: | --- |
| Connection Guard v0.6.2 | **≥ 130/s** | no limit below what the test machine sends |
| FoxGate 1.2.0-pre12 | 37/s | breaks at 40/s: 23 of 400 unchecked |
| ProxyShield 3.1.0 | 58/s | breaks at 62/s: 14 of 620 unchecked · fast admit off (shipped: skips home networks in waves) |
| VPNGuard 1.2.0 | < 3/s | at 3/s: 30 of 30 unchecked, p95 10 s |
| KauriVPN 1.10.1.1 | 15/s | breaks at 18/s: 14 of 180 unchecked · checks after the join |
| AdvancedAntiVPN 2.31.8 | 6/s | breaks at 9/s: p95 7.3 s |
| *Test machine without a plugin* | 147/s | the most joins a second this runner sends |

## Detection and false positives

828 real addresses, as shipped, no API keys. Each number: addresses blocked.

|   | Connection Guard v0.6.2 | FoxGate 1.2.0-pre12 | ProxyShield 3.1.0 | VPNGuard 1.2.0 | KauriVPN 1.10.1.1 | AdvancedAntiVPN 2.31.8 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ***Should be blocked · higher is better*** | | | | | | |
| Commercial VPNs (260) | **260** | 256 | **260** | 259 | 233 | 81 |
| Newly added VPN servers (40) | **40** | **40** | **40** | **40** | **40** | 8 |
| VPNs over IPv6 (40) | **40** | **40** | **40** | 33 | 13 | 9 |
| Tor exits (80) | **80** | **80** | **80** | 79 | 76 | 21 |
| Public proxies (100) | **100** | **100** | **100** | 97 | 72 | 31 |
| **Blocked of 520** | **520** | 516 | **520** | 508 | 434 | 150 |
| ***Should get in · fewer refused is better*** | | | | | | |
| Home connections (149) | **0** | 1 | 1 | 1 | 6 | 0 |
| Home connections, IPv6 (60) | **1** | **1** | 2 | 3 | 3 | 0 |
| Mobile networks (98) | **0** | **0** | **0** | 1 | 3 | 0 |
| **Refused of 307** | **1** | 2 | 3 | 5 | 12 | 0 |
| ***Rates*** | | | | | | |
| True flags · bad addresses blocked | **100.0 %** | 99.2 % | **100.0 %** | 97.7 % | 83.5 % | 28.8 % |
| False flags · good players refused | **0.3 %** | 0.7 % | 1.0 % | 1.6 % | 3.9 % | 0.0 % |
| ***Not graded · blocking these is a policy choice*** | | | | | | |
| Not an access network (tunnel, hosting, campus) (1) | 0 blocked | 0 blocked | 0 blocked | 0 blocked | 0 blocked | 0 blocked |

> Connection Guard v0.6.2, FoxGate 1.2.0-pre12, ProxyShield 3.1.0, VPNGuard 1.2.0, AdvancedAntiVPN 2.31.8 ask ProxyCheck without a key, as shipped. ProxyCheck answers 100 such lookups a day per server; each plugin ran on a server of its own, and after its 100 ProxyCheck answered it no more, as on a busy real server.  
> Not counted: 1 contested address whose label was shown not to hold when measured (datasets/contested.json, with the evidence).  
> KauriVPN 1.10.1.1 lets every player in and checks afterwards: its blocks are kicks of a player who is already on the server. Its join times are therefore shown as "after join".  

## When detection services fail

VPN and Tor still refused while every service fails this way.

|   | Connection Guard v0.6.2 | FoxGate 1.2.0-pre12 | ProxyShield 3.1.0 | VPNGuard 1.2.0 | KauriVPN 1.10.1.1 | AdvancedAntiVPN 2.31.8 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Services healthy | ✅ | ✅ | ✅ | ❌ | ✅ | ❌ |
| Services time out | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ |
| Rate limited (429) | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ |
| Broken answers | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ |
| Cut-off answers | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ |
| **Home login while timing out** | **2.1 s** | 2.3 s | 6.7 s | 5 s | after join | 3 s |

## Redis outage

Correct decisions in under 10 s while the shared cache is down.

|   | Connection Guard v0.6.2 | FoxGate 1.2.0-pre12 | ProxyShield 3.1.0 | VPNGuard 1.2.0 | KauriVPN 1.10.1.1 | AdvancedAntiVPN 2.31.8 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Up | ✅ | no Redis | ✅ | no Redis | no Redis | no Redis |
| Refused | ✅ | no Redis | ✅ | no Redis | no Redis | no Redis |
| Black-holed | ✅ | no Redis | ✅ | no Redis | no Redis | no Redis |
| Restored | ✅ | no Redis | ✅ | no Redis | no Redis | no Redis |
| Start while down | ✅ | no Redis | ✅ | no Redis | no Redis | no Redis |
| – not measured in this run |  |  |  |  |  |  |

## Platforms and release quality

Fixed VPN, Tor, home and mobile joins on every platform; counts are platforms passed.

|   | Connection Guard v0.6.2 | FoxGate 1.2.0-pre12 | ProxyShield 3.1.0 | VPNGuard 1.2.0 | KauriVPN 1.10.1.1 | AdvancedAntiVPN 2.31.8 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Paper | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ |
| Folia | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ |
| Velocity | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ |
| BungeeCord | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ |
| Installs cleanly | ✅ (4/4) | ✅ (4/4) | ✅ (4/4) | ❌ (3/4) | ❌ (3/4) | ❌ (3/4) |
| Blocks VPN and Tor out of the box | ✅ (4/4) | ✅ (4/4) | ✅ (4/4) | ❌ (0/4) | ❌ (3/4) | ❌ (0/4) |
| Upgrade keeps the operator's settings | ✅ (2/2) | ✅ (2/2) | ✅ (2/2) | ✅ (2/2) | ✅ (2/2) | – |
| Broken config reload stays protected | ✅ (2/2) | ✅ (2/2) | ✅ (2/2) | ❌ (1/2) | ✅ (2/2) | ❌ (1/2) |
| API keys never leak | ✅ (2/2) | ✅ (2/2) | ✅ (2/2) | ✅ (2/2) | ✅ (2/2) | ✅ (2/2) |

## Detection services on their own

*696 addresses* · Score = 100 × (share caught − 3 × share refused) − 5 per second of median time. Each service at its own quota; hosting alone is not a hit. Flag rates of all addresses; unanswered counts as not flagged.

| Service | Score | VPN, Tor, proxies caught | True flags | Home and mobile refused | False flags | Answered | Median time | Access |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| PaperStream Intel | **99.1** | **390/390** | **100.0 %** | **0/306** | **0.0 %** | 696/696 | 184 ms | keyless |
| zowi | 98.2 | 389/390 | 99.7 % | 1/306 | 0.3 % | 696/696 | 109 ms | keyless |
| ProxyCheck | 97.2 | 388/390 | 99.5 % | 1/306 | 0.3 % | 696/696 | 271 ms | key |
| ipapi.is | 96.3 | 378/390 | 96.9 % | **0/306** | **0.0 %** | 696/696 | 134 ms | key |
| Connection Guard Intel (own, see note) | 95.4 | 372/390 | 95.4 % | **0/306** | **0.0 %** | 696/696 | **< 0.1 ms** | **local lists, no quota** |
| IPQuery | 90.6 | 357/390 | 91.5 % | **0/306** | **0.0 %** | 696/696 | 183 ms | keyless |
| VPNAPI | 88.1 | 346/390 | 88.7 % | **0/306** | **0.0 %** | 696/696 | 133 ms | key |
| Blackbox | 88.0 | 361/390 | 92.6 % | 4/306 | 1.3 % | 696/696 | 129 ms | keyless |
| ip-check.net | 86.3 | 357/390 | 91.5 % | 4/306 | 1.3 % | 696/696 | 260 ms | keyless |
| IPLocate | 81.5 | 319/390 | 81.8 % | **0/306** | **0.0 %** | 696/696 | 52 ms | key |
| IP-API | 76.1 | 297/390 | 76.2 % | **0/306** | **0.0 %** | 696/696 | 17 ms | keyless |
| marvinmc.dev | 71.9 | 294/390 | 75.4 % | 1/306 | 0.3 % | 596/696 | 497 ms | keyless |
| funkemunky (KauriVPN) | 71.7 | 313/390 | 80.3 % | 8/306 | 2.6 % | 696/696 | 133 ms | keyless |
| IPHub | 68.7 | 281/390 | 72.1 % | 1/306 | 0.3 % | 596/696 | 478 ms | key |
| GetIPIntel | 64.1 | 261/390 | 66.9 % | 2/306 | 0.7 % | 498/696 | 176 ms | key |
| IP2Location.io | 22.3 | 89/390 | 22.8 % | 0/306 | 0.0 % | 696/696 | 109 ms | keyless |
| iprisk.info | 20.3 | 83/390 | 21.3 % | 0/306 | 0.0 % | 596/696 | 206 ms | keyless |
| FreeIPAPI | 4.2 | 21/390 | 5.4 % | 0/306 | 0.0 % | 696/696 | 235 ms | keyless |
| IPHunter | 0.0 | 0/390 | – | 0/306 | – | 0/696 | – | key |
| Negativity | 0.0 | 0/390 | 0.0 % | 0/306 | 0.0 % | 596/696 | 724 ms | keyless |
| rayzs.de | 0.0 | 0/390 | 0.0 % | 0/306 | 0.0 % | 696/696 | 199 ms | keyless |

> Not counted: 32 Tor exits and 17 public proxies of the dataset that had left the Tor exit list or the proxy list by the start of a run shown here.  
> Own: Connection Guard Intel is the benchmark author's project. Its VPN, Tor and proxy lists come from the same sources that label those addresses (proxies: monosans and proxifly, since 27 November 2026), so those numbers show coverage.  

---

Method, raw data and every log: github.com/gerolndnr/mc-antivpn-bench · runs 45508280763, 46122813240, 46131514969, 46236947491, 46236949408, 46236951201, 46236953311, 46236955369, 47494579907, 47494582100, 47494584221, 47494586226, 47494588131, 47494590098 · commit 95a1007  
Bold marks the best value in each row. Results describe this setup and dataset, not every server.  
Conflict of interest: maintained by the author of Connection Guard.  
Other plugin authors can contest adapters and results (METHODOLOGY 10).  
