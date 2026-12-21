# Anti-VPN plugins, measured.

*Published run · 20–21 December 2026 · Velocity*

6 unmodified plugins on the same server, with the same players and the same simulated detection services.

The same numbers as the [overview graphic](overview-dark.png), redrawn after each run. Bold marks the best value in each row.

## Stress test: 1,000 players join in 20 seconds

*Velocity · median of 3 rounds* · Players checked, by a detection service or the plugin's own list. Unchecked players got in without an answer or were cut off. Higher is better. Cut off: closed by the proxy after 30 s.

| Plugin | Result | Detail |
| --- | ---: | --- |
| Connection Guard v0.7.0 | **1,000 of 1,000** | decided within 822 ms |
| FoxGate 1.2.0-pre12 | 934 of 1,000 | decided within 1.2 s · 66 unchecked |
| ProxyShield 3.1.0 | 739 of 1,000 | decided within 1.8 s · 261 unchecked · fast admit off (shipped: skips home networks in waves) |
| VPNGuard 1.2.0 | 9 of 1,000 | decided within 11 s · 991 unchecked |
| KauriVPN 1.10.1.1 | after join | lets everyone in, kicks later |
| AdvancedAntiVPN 2.31.8 | 467 of 1,000 | decided within 27.8 s · 533 unchecked · 535 cut off |

## Everyday joins

Same simulated services, same delays and free-tier limits for every plugin.

|   | Connection Guard v0.7.0 | FoxGate 1.2.0-pre12 | ProxyShield 3.1.0 | VPNGuard 1.2.0 | KauriVPN 1.10.1.1 | AdvancedAntiVPN 2.31.8 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Single join, p95 | 290 ms | 578 ms | 989 ms | **289 ms** | after join | 450 ms |
| Repeat join, p50 | 2.1 ms | 303 ms | 1.5 ms | **1.4 ms** | after join | 3.3 ms |
| Lookups, 100 same-IP joins | **1** | 6 | 2 | **1** | 2 | 300 |
| Players checked in the stress test | **1,000** | 934 | 739 | 9 | 465 | 467 |
| Start-up | 7.0 s | 8.6 s | 16.8 s | **6.3 s** | 6.4 s | 6.9 s |

## Load limit: joins a second until checks fail

*Velocity · 1 round* · Rising join rates, 10 s each, fresh players, 60 s rest; then halving to within 5/s. A rate works when 99 % get a decision, 99 % are checked and p95 stays under 5 s. Higher is better.

| Plugin | Result | Detail |
| --- | ---: | --- |
| Connection Guard v0.7.0 | ≥ 44/s | no limit below what the test machine sends |
| FoxGate 1.2.0-pre12 | 34/s | breaks at 39/s: 5 of 390 unchecked |
| ProxyShield 3.2.0 | **109/s** | breaks at 126/s: 31 of 1,260 unchecked |
| VPNGuard 1.2.0 | < 3/s | at 3/s: 30 of 30 unchecked, p95 10 s |
| KauriVPN 1.10.1.1 | 15/s | breaks at 18/s: 14 of 180 unchecked · checks after the join |
| AdvancedAntiVPN 2.31.8 | 9/s | breaks at 12/s: p95 9.3 s |
| *Test machine without a plugin* | 160/s | the most joins a second this runner sends |

## Detection and false positives

818 real addresses, as shipped, no API keys. Each number: addresses blocked.

|   | Connection Guard v0.7.0 | FoxGate 1.2.0-pre12 | ProxyShield 3.2.0 | VPNGuard 1.2.0 | KauriVPN 1.10.1.1 | AdvancedAntiVPN 2.31.8 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ***Should be blocked · higher is better*** | | | | | | |
| Commercial VPNs (260) | **260** | 255 | **260** | 259 | 239 | 43 |
| Newly added VPN servers (60) | **60** | **60** | **60** | 46 | 41 | 6 |
| VPNs over IPv6 (40) | **40** | **40** | **40** | 32 | 17 | 0 |
| Tor exits (78) | **78** | **78** | **78** | 74 | 77 | 19 |
| Public proxies (71) | 69 | **71** | **71** | 36 | 37 | 12 |
| **Blocked of 509** | 507 | 504 | **509** | 447 | 411 | 80 |
| ***Should get in · fewer refused is better*** | | | | | | |
| Home connections (149) | **0** | 3 | 3 | 1 | 3 | 0 |
| Home connections, IPv6 (60) | **0** | 1 | 1 | 2 | 1 | 0 |
| Mobile networks (100) | **0** | **0** | **0** | **0** | 3 | 0 |
| **Refused of 309** | **0** | 4 | 4 | 3 | 7 | 0 |
| ***Rates*** | | | | | | |
| True flags · bad addresses blocked | 99.6 % | 99.0 % | **100.0 %** | 87.8 % | 80.7 % | 15.7 % |
| False flags · good players refused | **0.0 %** | 1.3 % | 1.3 % | 1.0 % | 2.3 % | 0.0 % |

> Connection Guard v0.7.0, FoxGate 1.2.0-pre12, ProxyShield 3.2.0, VPNGuard 1.2.0, AdvancedAntiVPN 2.31.8 ask ProxyCheck without a key, as shipped. ProxyCheck answers 100 such lookups a day per server; each plugin ran on a server of its own, and after its 100 ProxyCheck answered it no more, as on a busy real server.  
> Not counted: 2 Tor exits and 29 public proxies of the dataset that had left the Tor exit list or the proxy list by the start of a run shown here. Flagging them is neither right nor wrong any more.  
> Not counted: 1 contested address whose label was shown not to hold when measured (datasets/contested.json, with the evidence).  
> KauriVPN 1.10.1.1 lets every player in and checks afterwards: its blocks are kicks of a player who is already on the server. Its join times are therefore shown as "after join".  

## When detection services fail

VPN and Tor still refused while every service fails this way.

|   | Connection Guard v0.7.0 | FoxGate 1.2.0-pre12 | ProxyShield 3.2.0 | VPNGuard 1.2.0 | KauriVPN 1.10.1.1 | AdvancedAntiVPN 2.31.8 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Services healthy | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Services time out | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ |
| Rate limited (429) | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ |
| Broken answers | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ |
| Cut-off answers | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ |
| **Home login while timing out** | 2.1 s | 2.3 s | **1 s** | 5 s | after join | 3 s |

## Redis outage

Correct decisions in under 10 s while the shared cache is down.

|   | Connection Guard v0.7.0 | FoxGate 1.2.0-pre12 | ProxyShield 3.2.0 | VPNGuard 1.2.0 | KauriVPN 1.10.1.1 | AdvancedAntiVPN 2.31.8 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Up | ✅ | no Redis | ✅ | no Redis | no Redis | no Redis |
| Refused | ✅ | no Redis | ✅ | no Redis | no Redis | no Redis |
| Black-holed | ✅ | no Redis | ✅ | no Redis | no Redis | no Redis |
| Restored | ✅ | no Redis | ✅ | no Redis | no Redis | no Redis |
| Start while down | ✅ | no Redis | ✅ | no Redis | no Redis | no Redis |
| – not measured in this run |  |  |  |  |  |  |

## Platforms and release quality

Fixed VPN, Tor, home and mobile joins on every platform; counts are platforms passed.

|   | Connection Guard v0.7.0 | FoxGate 1.2.0-pre12 | ProxyShield 3.2.0 | VPNGuard 1.2.0 | KauriVPN 1.10.1.1 | AdvancedAntiVPN 2.31.8 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Paper | ✅ | ✅ | ✅ | ❌ | ✅ | ✅ |
| Folia | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ |
| Velocity | ✅ | ✅ | ✅ | ❌ | ✅ | ✅ |
| BungeeCord | ✅ | ✅ | ✅ | ❌ | ✅ | ✅ |
| Installs cleanly | ✅ (4/4) | ✅ (4/4) | ✅ (4/4) | ❌ (3/4) | ❌ (3/4) | ❌ (3/4) |
| Blocks VPN and Tor out of the box | ✅ (4/4) | ✅ (4/4) | ✅ (4/4) | ❌ (0/4) | ❌ (3/4) | ❌ (0/4) |
| Upgrade keeps the operator's settings | ✅ (2/2) | ✅ (2/2) | ✅ (2/2) | ✅ (2/2) | ✅ (2/2) | – |
| Broken config reload stays protected | ✅ (2/2) | ✅ (2/2) | ✅ (2/2) | ❌ (1/2) | ✅ (2/2) | ❌ (1/2) |
| API keys never leak | ✅ (2/2) | ✅ (2/2) | ✅ (2/2) | ✅ (2/2) | ✅ (2/2) | ✅ (2/2) |

## Detection services on their own

*845 addresses* · Score = 100 × (share caught − 3 × share refused) − 5 per second of median time. Each service at its own quota; hosting alone is not a hit. Flag rates of all addresses; unanswered counts as not flagged.

| Service | Score | VPN, Tor, proxies caught | True flags | Home and mobile refused | False flags | Answered | Median time | Access |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| PaperStream Intel | **99.2** | **537/537** | **100.0 %** | **0/308** | **0.0 %** | 845/845 | 158 ms | keyless |
| zowi | **99.2** | **537/537** | **100.0 %** | **0/308** | **0.0 %** | 845/845 | 154 ms | keyless |
| ipapi.is | 91.8 | 522/537 | 97.2 % | 5/308 | 1.6 % | 845/845 | 99 ms | key |
| Blackbox | 91.3 | 514/537 | 95.7 % | 4/308 | 1.3 % | 845/845 | 112 ms | keyless |
| ip-check.net | 88.2 | 503/537 | 93.7 % | 4/308 | 1.3 % | 842/845 | 320 ms | keyless |
| VPNAPI | 81.4 | 474/537 | 88.3 % | 6/308 | 1.9 % | 845/845 | 211 ms | key |
| IP-API | 81.1 | 447/537 | 83.2 % | 2/308 | 0.6 % | 845/845 | **47 ms** | keyless |
| IPLocate | 80.7 | 436/537 | 81.2 % | **0/308** | **0.0 %** | 845/845 | 102 ms | key |
| IPHub | 80.3 | 443/537 | 82.5 % | **0/308** | **0.0 %** | 745/845 | 436 ms | key |
| IPQuery | 77.1 | 419/537 | 78.0 % | **0/308** | **0.0 %** | 845/845 | 189 ms | keyless |
| marvinmc.dev | 71.1 | 405/537 | 75.4 % | 2/308 | 0.6 % | 745/845 | 477 ms | keyless |
| ProxyCheck | 66.8 | 368/537 | 68.5 % | **0/308** | **0.0 %** | 845/845 | 344 ms | key |
| funkemunky (KauriVPN) | 66.7 | 420/537 | 78.2 % | 9/308 | 2.9 % | 832/845 | 551 ms | keyless |
| GetIPIntel | 54.2 | 297/537 | 55.3 % | **0/308** | **0.0 %** | 498/845 | 219 ms | key |
| IP2Location.io | 24.3 | 145/537 | 27.0 % | 2/308 | 0.6 % | 845/845 | 142 ms | keyless |
| iprisk.info | 19.5 | 111/537 | 20.7 % | 0/308 | 0.0 % | 745/845 | 236 ms | keyless |
| FreeIPAPI | 7.9 | 60/537 | 11.2 % | 2/308 | 0.6 % | 845/845 | 261 ms | keyless |
| IPHunter | 0.0 | 0/537 | – | 0/308 | – | 0/845 | – | key |
| Negativity | 0.0 | 0/537 | 0.0 % | 0/308 | 0.0 % | 745/845 | 818 ms | keyless |
| rayzs.de | 0.0 | 0/537 | 0.0 % | 0/308 | 0.0 % | 836/845 | 239 ms | keyless |
| VPNDetection | 0.0 | 0/537 | – | 0/308 | – | 0/845 | – | key |
| ***Not ranked · the benchmark author's own service*** | | | | | | | | |
| Connection Guard Intel (see note) | not ranked | 537/537 | 100.0 % | 0/308 | 0.0 % | 845/845 | < 0.1 ms | local lists, no quota |

> Not counted: 35 Tor exits and 19 public proxies of the dataset that had left the Tor exit list or the proxy list by the start of a run shown here.  
> Own: Connection Guard Intel is the benchmark author's project and not ranked. Its VPN, Tor and proxy lists come from the same sources that label those addresses (proxies: monosans and proxifly, since 27 November 2026), so its numbers show coverage, not detection.  

---

Method, raw data and every log: github.com/gerolndnr/mc-antivpn-bench · runs 50582739520, 50582741099, 50582742576, 50582744037, 50582745530, 50582747025, 50736148578, 50736151286, 50736156210, 50736158793, 50736161301, 50844905465, 50844916331, 50844922414, 50844928910, 50844935338 · commit 452327c  
Bold marks the best value in each row. Results describe this setup and dataset, not every server.  
Conflict of interest: maintained by the author of Connection Guard.  
Other plugin authors can contest adapters and results (METHODOLOGY 10).  
