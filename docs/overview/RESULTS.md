# Anti-VPN plugins, measured.

*Published run · 27 December 2026 – 1 January 2027 · Velocity*

6 unmodified plugins on the same server, with the same players and the same simulated detection services.

The same numbers as the [overview graphic](overview-dark.png), redrawn after each run. Bold marks the best value in each row.

## Stress test: 1,000 players join in 20 seconds

*Velocity · median of 3 rounds* · Players checked, by a detection service or the plugin's own list. Unchecked players got in without an answer or were cut off. Higher is better.

| Plugin | Result | Detail |
| --- | ---: | --- |
| Connection Guard v0.7.0 | **1,000 of 1,000** | decided within 1.8 s |
| FoxGate 1.2.0-pre12 | 854 of 1,000 | decided within 1.6 s · 146 unchecked |
| ProxyShield 3.2.0 | **1,000 of 1,000** | decided within 1.1 s |
| KauriVPN 1.10.1.1 | after join | lets everyone in, kicks later |

## Everyday joins

Same simulated services, same delays and free-tier limits for every plugin.

|   | Connection Guard v0.7.0 | FoxGate 1.2.0-pre12 | ProxyShield 3.2.0 | KauriVPN 1.10.1.1 |
| --- | ---: | ---: | ---: | ---: |
| Single join, p95 | 289 ms | 600 ms | **288 ms** | after join |
| Repeat join, p50 | 2.5 ms | 3.4 ms | **1.8 ms** | after join |
| Lookups, 100 same-IP joins | **1** | 5 | **1** | 2 |
| Players checked in the stress test | **1,000** | 854 | **1,000** | 389 |
| Start-up | 6.9 s | 7.9 s | 6.4 s | **6.3 s** |

## Load limit: joins a second until checks fail

*Velocity · 1 round* · Rising join rates, 10 s each, fresh players, 60 s rest; then halving to within 5/s. A rate works when 99 % get a decision, 99 % are checked and p95 stays under 5 s. Higher is better.

| Plugin | Result | Detail |
| --- | ---: | --- |
| Connection Guard v0.7.0 | **≥ 138/s** | no limit below what the test machine sends |
| FoxGate 1.2.0-pre12 | 43/s | breaks at 46/s: 45 of 460 unchecked |
| ProxyShield 3.2.0 | 120/s | breaks at 126/s: 25 of 1,260 unchecked |
| VPNGuard 1.2.0 | < 3/s | at 3/s: 30 of 30 unchecked, p95 10 s |
| KauriVPN 1.10.1.1 | 15/s | breaks at 18/s: 13 of 180 unchecked · checks after the join |
| AdvancedAntiVPN 2.31.8 | 6/s | breaks at 9/s: p95 6.1 s |
| *Test machine without a plugin* | 142/s | the most joins a second this runner sends |

## Detection and false positives

838 real addresses, as shipped, no API keys. Each number: addresses blocked.

|   | Connection Guard v0.7.0 | FoxGate 1.2.0-pre12 | ProxyShield 3.2.0 | VPNGuard 1.2.0 | KauriVPN 1.10.1.1 | AdvancedAntiVPN 2.31.8 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ***Should be blocked · higher is better*** | | | | | | |
| Commercial VPNs (250) | **250** | 243 | **250** | 0 | 223 | 115 |
| Newly added VPN servers (60) | **60** | **60** | **60** | 0 | 40 | 25 |
| VPNs over IPv6 (40) | **40** | **40** | **40** | 0 | 13 | 0 |
| Tor exits (79) | **79** | **79** | **79** | 0 | 72 | 62 |
| Public proxies (100) | **100** | **100** | **100** | 0 | 54 | 62 |
| **Blocked of 529** | **529** | 522 | **529** | 0 | 402 | 264 |
| ***Should get in · fewer refused is better*** | | | | | | |
| Home connections (149) | **0** | **0** | **0** | 0 | 6 | 0 |
| Home connections, IPv6 (60) | **0** | **0** | **0** | 0 | 1 | 0 |
| Mobile networks (100) | **0** | **0** | **0** | 0 | 3 | 0 |
| **Refused of 309** | **0** | **0** | **0** | 0 | 10 | 0 |
| ***Rates*** | | | | | | |
| True flags · bad addresses blocked | **100.0 %** | 98.7 % | **100.0 %** | 0.0 % | 76.0 % | 49.9 % |
| False flags · good players refused | **0.0 %** | **0.0 %** | **0.0 %** | 0.0 % | 3.2 % | 0.0 % |

> Connection Guard v0.7.0, FoxGate 1.2.0-pre12, ProxyShield 3.2.0, VPNGuard 1.2.0, AdvancedAntiVPN 2.31.8 ask ProxyCheck without a key, as shipped. ProxyCheck answers 100 such lookups a day per server; each plugin ran on a server of its own, and after its 100 ProxyCheck answered it no more, as on a busy real server.  
> Not counted: 1 Tor exit of the dataset that had left the Tor exit list or the proxy list by the start of a run shown here. Flagging them is neither right nor wrong any more.  
> Not counted: 1 contested address whose label was shown not to hold when measured (datasets/contested.json, with the evidence).  
> KauriVPN 1.10.1.1 lets every player in and checks afterwards: its blocks are kicks of a player who is already on the server. Its join times are therefore shown as "after join".  

## When detection services fail

VPN and Tor still refused while every service fails this way.

|   | Connection Guard v0.7.0 | FoxGate 1.2.0-pre12 | ProxyShield 3.2.0 | VPNGuard 1.2.0 | KauriVPN 1.10.1.1 | AdvancedAntiVPN 2.31.8 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Services healthy | ✅ | ✅ | ✅ | ✅ | ❌ | ❌ |
| Services time out | ✅ | ❌ | ✅ | ❌ | ❌ | ❌ |
| Rate limited (429) | ✅ | ❌ | ✅ | ❌ | ❌ | ❌ |
| Broken answers | ✅ | ❌ | ✅ | ❌ | ❌ | ❌ |
| Cut-off answers | ✅ | ❌ | ✅ | ❌ | ❌ | ❌ |
| **Home login while timing out** | 2.1 s | 2 s | **1 s** | 5 s | after join | 3 s |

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
| Paper | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Folia | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ |
| Velocity | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| BungeeCord | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Installs cleanly | ✅ (4/4) | ✅ (4/4) | ✅ (4/4) | ❌ (3/4) | ❌ (3/4) | ❌ (3/4) |
| Blocks VPN and Tor out of the box | ✅ (4/4) | ✅ (4/4) | ✅ (4/4) | ❌ (0/4) | ❌ (3/4) | ❌ (0/4) |
| Upgrade keeps the operator's settings | ✅ (2/2) | ✅ (2/2) | ✅ (2/2) | ✅ (2/2) | ✅ (2/2) | – |
| Broken config reload stays protected | ✅ (2/2) | ✅ (2/2) | ✅ (2/2) | ❌ (1/2) | ✅ (2/2) | ❌ (1/2) |
| API keys never leak | ✅ (2/2) | ✅ (2/2) | ✅ (2/2) | ✅ (2/2) | ✅ (2/2) | ✅ (2/2) |

## Detection services on their own

*849 addresses* · Score = 100 × (share caught − 3 × share refused) − 5 per second of median time. Each service at its own quota; hosting alone is not a hit. Flag rates of all addresses; unanswered counts as not flagged.

| Service | Score | VPN, Tor, proxies caught | True flags | Home and mobile refused | False flags | Answered | Median time | Access |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| PaperStream Intel | **99.5** | **540/540** | **100.0 %** | **0/309** | **0.0 %** | 849/849 | 110 ms | keyless |
| zowi | 99.0 | 539/540 | 99.8 % | **0/309** | **0.0 %** | 849/849 | 163 ms | keyless |
| ipapi.is | 92.7 | 519/540 | 96.1 % | 3/309 | 1.0 % | 849/849 | 103 ms | key |
| Blackbox | 85.7 | 513/540 | 95.0 % | 9/309 | 2.9 % | 849/849 | 118 ms | keyless |
| IPLocate | 82.5 | 448/540 | 83.0 % | **0/309** | **0.0 %** | 849/849 | 102 ms | key |
| ip-check.net | 82.4 | 501/540 | 92.8 % | 9/309 | 2.9 % | 848/849 | 335 ms | keyless |
| VPNAPI | 80.3 | 474/540 | 87.8 % | 7/309 | 2.3 % | 849/849 | 141 ms | key |
| IPHub | 79.1 | 439/540 | 81.3 % | **0/309** | **0.0 %** | 749/849 | 442 ms | key |
| IP-API | 78.8 | 427/540 | 79.1 % | **0/309** | **0.0 %** | 849/849 | **46 ms** | keyless |
| marvinmc.dev | 70.8 | 410/540 | 75.9 % | 3/309 | 1.0 % | 749/849 | 440 ms | keyless |
| IPQuery | 70.3 | 385/540 | 71.3 % | **0/309** | **0.0 %** | 849/849 | 192 ms | keyless |
| funkemunky (KauriVPN) | 66.9 | 416/540 | 77.0 % | 7/309 | 2.3 % | 849/849 | 676 ms | keyless |
| ProxyCheck | 66.8 | 370/540 | 68.5 % | **0/309** | **0.0 %** | 849/849 | 343 ms | key |
| GetIPIntel | 52.3 | 293/540 | 54.3 % | 1/309 | 0.3 % | 499/849 | 203 ms | key |
| IP2Location.io | 28.8 | 159/540 | 29.4 % | 0/309 | 0.0 % | 849/849 | 134 ms | keyless |
| iprisk.info | 17.3 | 100/540 | 18.5 % | 0/309 | 0.0 % | 749/849 | 241 ms | keyless |
| FreeIPAPI | 7.7 | 49/540 | 9.1 % | 0/309 | 0.0 % | 849/849 | 268 ms | keyless |
| IPHunter | 0.0 | 0/540 | – | 0/309 | – | 0/849 | – | key |
| Negativity | 0.0 | 0/540 | 0.0 % | 0/309 | 0.0 % | 749/849 | 811 ms | keyless |
| rayzs.de | 0.0 | 0/540 | 0.0 % | 0/309 | 0.0 % | 849/849 | 241 ms | keyless |
| VPNDetection | 0.0 | 0/540 | – | 0/309 | – | 0/849 | – | key |
| ***Not ranked · the benchmark author's own service*** | | | | | | | | |
| Connection Guard Intel (see note) | not ranked | 537/540 | 99.4 % | 0/309 | 0.0 % | 849/849 | < 0.1 ms | local lists, no quota |

> Not counted: 38 Tor exits and 22 public proxies of the dataset that had left the Tor exit list or the proxy list by the start of a run shown here.  
> Own: Connection Guard Intel is the benchmark author's project and not ranked. Its VPN, Tor and proxy lists come from the same sources that label those addresses (proxies: monosans and proxifly, since 27 November 2026), so its numbers show coverage, not detection.  

---

Method, raw data and every log: github.com/gerolndnr/mc-antivpn-bench · runs 52063320172, 52063322416, 52063324489, 52063326613, 52063328606, 52063330701, 53101802300, 53101804127, 53101806153, 53101808265, 53101810410, 53101812543 · commit 57e51d6  
Bold marks the best value in each row. Results describe this setup and dataset, not every server.  
Conflict of interest: maintained by the author of Connection Guard.  
Other plugin authors can contest adapters and results (METHODOLOGY 10).  
