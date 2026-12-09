# Anti-VPN plugins, measured.

*Published run · 24 November – 8 December 2026 · Velocity*

6 unmodified plugins on the same server, with the same players and the same simulated detection services.

The same numbers as the [overview graphic](overview-dark.png), redrawn after each run. Bold marks the best value in each row.

## Stress test: 1,000 players join in 20 seconds

*Velocity · median of 3 rounds* · Players checked, by a detection service or the plugin's own list. Unchecked players got in without an answer or were cut off. Higher is better. Cut off: closed by the proxy after 30 s.

| Plugin | Result | Detail |
| --- | ---: | --- |
| Connection Guard v0.6.2 | **1,000 of 1,000** | decided within 916 ms |
| FoxGate 1.2.0-pre12 | 961 of 1,000 | decided within 1.1 s · 39 unchecked |
| ProxyShield 3.1.0 | 733 of 1,000 | decided within 1.8 s · 267 unchecked · fast admit off (shipped: skips home networks in waves) |
| VPNGuard 1.2.0 | 10 of 1,000 | decided within 10.8 s · 990 unchecked |
| AdvancedAntiVPN 2.31.8 | 477 of 1,000 | decided within 27.2 s · 523 unchecked · 527 cut off |

## Everyday joins

Same simulated services, same delays and free-tier limits for every plugin.

|   | Connection Guard v0.6.2 | FoxGate 1.2.0-pre12 | ProxyShield 3.1.0 | VPNGuard 1.2.0 | AdvancedAntiVPN 2.31.8 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Single join, p95 | 289 ms | 578 ms | 990 ms | **286 ms** | 417 ms |
| Repeat join, p50 | 2.4 ms | 3.4 ms | **1.6 ms** | 1.7 ms | 3.0 ms |
| Lookups, 100 same-IP joins | **1** | 6 | 2 | **1** | 300 |
| Players checked in the stress test | **1,000** | 961 | 733 | 10 | 477 |
| Start-up | 6.3 s | 7.7 s | 18.2 s | **6.1 s** | 6.5 s |

## Load limit: joins a second until checks fail

*Velocity · 1 round* · Rising join rates, 10 s each, fresh players, 60 s rest; then halving to within 5/s. A rate works when 99 % get a decision, 99 % are checked and p95 stays under 5 s. Higher is better.

| Plugin | Result | Detail |
| --- | ---: | --- |
| Connection Guard v0.6.2 | **≥ 135/s** | no limit below what the test machine sends |
| FoxGate 1.2.0-pre12 | 31/s | breaks at 34/s: 9 of 340 unchecked |
| ProxyShield 3.1.0 | 58/s | breaks at 62/s: 14 of 620 unchecked · fast admit off (shipped: skips home networks in waves) |
| VPNGuard 1.2.0 | < 3/s | at 3/s: 30 of 30 unchecked, p95 10 s |
| KauriVPN 1.10.1.1 | 15/s | breaks at 18/s: 14 of 180 unchecked · checks after the join |
| AdvancedAntiVPN 2.31.8 | 6/s | breaks at 9/s: p95 7 s |
| *Test machine without a plugin* | 149/s | the most joins a second this runner sends |

## Detection and false positives

837 real addresses, as shipped, no API keys. Each number: addresses blocked.

|   | Connection Guard v0.6.2 | FoxGate 1.2.0-pre12 | ProxyShield 3.1.0 | VPNGuard 1.2.0 | KauriVPN 1.10.1.1 | AdvancedAntiVPN 2.31.8 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ***Should be blocked · higher is better*** | | | | | | |
| Commercial VPNs (260) | **260** | 258 | **260** | **260** | 220 | 78 |
| Newly added VPN servers (49) | **49** | **49** | **49** | 47 | 37 | 14 |
| VPNs over IPv6 (40) | **40** | **40** | **40** | 35 | 11 | 8 |
| Tor exits (79) | **79** | **79** | **79** | 77 | 68 | 19 |
| Public proxies (100) | **100** | **100** | **100** | 93 | 59 | 33 |
| **Blocked of 528** | **528** | 526 | **528** | 512 | 395 | 152 |
| ***Should get in · fewer refused is better*** | | | | | | |
| Home connections (149) | **0** | **0** | **0** | **0** | 3 | 0 |
| Home connections, IPv6 (60) | **0** | **0** | **0** | **0** | 2 | 0 |
| Mobile networks (100) | 1 | **0** | 1 | 2 | 3 | 0 |
| **Refused of 309** | 1 | **0** | 1 | 2 | 8 | 0 |
| ***Rates*** | | | | | | |
| True flags · bad addresses blocked | **100.0 %** | 99.6 % | **100.0 %** | 97.0 % | 74.8 % | 28.8 % |
| False flags · good players refused | 0.3 % | **0.0 %** | 0.3 % | 0.6 % | 2.6 % | 0.0 % |

> Connection Guard v0.6.2, FoxGate 1.2.0-pre12, ProxyShield 3.1.0, VPNGuard 1.2.0, AdvancedAntiVPN 2.31.8 ask ProxyCheck without a key, as shipped. ProxyCheck answers 100 such lookups a day per server; each plugin ran on a server of its own, and after its 100 ProxyCheck answered it no more, as on a busy real server.  
> Not counted: 1 Tor exit of the dataset that had left the Tor exit list or the proxy list by the start of a run shown here. Flagging them is neither right nor wrong any more.  
> Not counted: 1 contested address whose label was shown not to hold when measured (datasets/contested.json, with the evidence).  
> KauriVPN 1.10.1.1 lets every player in and checks afterwards: its blocks are kicks of a player who is already on the server. Its join times are therefore shown as "after join".  

## When detection services fail

VPN and Tor still refused while every service fails this way.

|   | Connection Guard v0.6.2 | FoxGate 1.2.0-pre12 | ProxyShield 3.1.0 | VPNGuard 1.2.0 | KauriVPN 1.10.1.1 | AdvancedAntiVPN 2.31.8 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Services healthy | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ |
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
| Blocks VPN and Tor out of the box | ✅ (4/4) | ✅ (4/4) | ✅ (4/4) | ❌ (0/4) | ❌ (0/4) | ❌ (0/4) |
| Upgrade keeps the operator's settings | ✅ (2/2) | ✅ (2/2) | ✅ (2/2) | ✅ (2/2) | ✅ (2/2) | – |
| Broken config reload stays protected | ✅ (2/2) | ❌ (0/2) | ✅ (2/2) | ❌ (1/2) | – | ❌ (1/2) |
| API keys never leak | ✅ (2/2) | ✅ (2/2) | ✅ (2/2) | ✅ (2/2) | ✅ (2/2) | ✅ (2/2) |

## Detection services on their own

*827 addresses* · Score = 100 × (share caught − 3 × share refused) − 5 per second of median time. Each service at its own quota; hosting alone is not a hit. Flag rates of all addresses; unanswered counts as not flagged.

| Service | Score | VPN, Tor, proxies caught | True flags | Home and mobile refused | False flags | Answered | Median time | Access |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| ProxyCheck | **97.8** | **511/520** | **98.3 %** | **0/307** | **0.0 %** | 827/827 | 93 ms | key |
| zowi | 96.8 | 505/520 | 97.1 % | **0/307** | **0.0 %** | 824/827 | 62 ms | keyless |
| ipapi.is | 91.5 | 492/520 | 94.6 % | 3/307 | 1.0 % | 827/827 | 40 ms | key |
| Blackbox | 89.5 | 503/520 | 96.7 % | 7/307 | 2.3 % | 827/827 | 81 ms | keyless |
| IP-API | 89.5 | 466/520 | 89.6 % | **0/307** | **0.0 %** | 827/827 | **27 ms** | keyless |
| VPNAPI | 88.3 | 467/520 | 89.8 % | 1/307 | 0.3 % | 827/827 | 97 ms | key |
| IPQuery | 87.2 | 458/520 | 88.1 % | **0/307** | **0.0 %** | 827/827 | 167 ms | keyless |
| ip-check.net (earlier run, 29 Nov) | 86.3 | 357/390 | 91.5 % | 4/306 | 1.3 % | 696/696 | 260 ms | keyless |
| PaperStream Intel | 80.9 | 433/520 | 83.3 % | 1/307 | 0.3 % | 827/827 | 286 ms | keyless |
| IPHub | 78.5 | 416/520 | 80.0 % | **0/307** | **0.0 %** | 727/827 | 309 ms | key |
| IPLocate | 78.0 | 412/520 | 79.2 % | 1/307 | 0.3 % | 827/827 | 48 ms | key |
| marvinmc.dev | 74.7 | 396/520 | 76.2 % | **0/307** | **0.0 %** | 727/827 | 300 ms | keyless |
| funkemunky (KauriVPN) (earlier run, 29 Nov) | 71.7 | 313/390 | 80.3 % | 8/306 | 2.6 % | 696/696 | 133 ms | keyless |
| GetIPIntel | 54.5 | 296/520 | 56.9 % | 2/307 | 0.7 % | 498/827 | 102 ms | key |
| iprisk.info | 17.1 | 93/520 | 17.9 % | 0/307 | 0.0 % | 727/827 | 151 ms | keyless |
| IP2Location.io | 15.5 | 82/520 | 15.8 % | 0/307 | 0.0 % | 827/827 | 44 ms | keyless |
| FreeIPAPI | 2.8 | 19/520 | 3.7 % | 0/307 | 0.0 % | 827/827 | 171 ms | keyless |
| IPHunter | 0.0 | 0/520 | – | 0/307 | – | 0/827 | – | key |
| Negativity | 0.0 | 2/520 | 0.4 % | 0/307 | 0.0 % | 727/827 | 583 ms | keyless |
| rayzs.de | 0.0 | 0/520 | 0.0 % | 0/307 | 0.0 % | 827/827 | 238 ms | keyless |
| ***Not ranked · the benchmark author's own service*** | | | | | | | | |
| Connection Guard Intel (see note) | not ranked | 520/520 | 100.0 % | 0/307 | 0.0 % | 827/827 | < 0.1 ms | local lists, no quota |

> Not counted: 33 Tor exits and 21 public proxies of the dataset that had left the Tor exit list or the proxy list by the start of a run shown here.  
> Earlier run: a service that was down in, or not part of, the newest run keeps its earlier result, counted on the addresses of that run.  
> Own: Connection Guard Intel is the benchmark author's project and not ranked. Its VPN, Tor and proxy lists come from the same sources that label those addresses (proxies: monosans and proxifly, since 27 November 2026), so its numbers show coverage, not detection.  

---

Method, raw data and every log: github.com/gerolndnr/mc-antivpn-bench · runs 45508280763, 46236955369, 47622405561, 47622408446, 47622410936, 47622412867, 47622414990, 47622417105, 48043871631, 48043876651, 48043880675, 48043885373, 48043890552, 48043894954 · commit 5082fcb, 95a1007  
Bold marks the best value in each row. Results describe this setup and dataset, not every server.  
Conflict of interest: maintained by the author of Connection Guard.  
Other plugin authors can contest adapters and results (METHODOLOGY 10).  
