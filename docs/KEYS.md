# Provider keys

**Where keys are used** (owner decisions, 13 October 2026):
- The `providers` family measures the detection services on their own (METHODOLOGY 7.9).
- The `optimal` detection series runs each plugin's best configuration with free keys (METHODOLOGY 4). It runs every night on a fifth of the dataset (Monday to Friday cover the week).

The standard plugin runs never get a key. The workflow passes keys only to those two, and `bench` drops every key for any other run before the interposer starts. In the optimal series, plugin configurations hold canaries, and the interposer swaps them for the real key only toward that key's own host.

| Secret | Where | Free tier | Used by |
| --- | --- | --- | --- |
| `PROXYCHECK_KEY` | <https://proxycheck.io/dashboard/> | 1,000 queries per day | the `optimal` series; `providers` only when `PROXYCHECK_KEY_2` is not set |
| `PROXYCHECK_KEY_2` | a second ProxyCheck account | 1,000 queries per day | `providers` with `use_keys` |
| `VPNAPI_KEY` | <https://vpnapi.io/dashboard> | 1,000 queries per day | `providers` with `use_keys`, the `optimal` series |

Create the accounts yourself, then add the keys as repository secrets: *Settings → Secrets and variables → Actions → New repository secret*. Alternatively, run in your own terminal:

```sh
gh secret set PROXYCHECK_KEY -R gerolndnr/mc-antivpn-bench
gh secret set VPNAPI_KEY -R gerolndnr/mc-antivpn-bench
```

`gh` asks for the value interactively, so it never lands in your shell history. Without `use_keys`, the `providers` family asks ProxyCheck and VPNAPI keyless.

The `providers` family (METHODOLOGY 7.9) also measures services that only answer with a free key. Each is optional; a service without its key is skipped and listed as such:

| Secret | Where | Free tier |
| --- | --- | --- |
| `PROVIDER_KEY_IPAPI_IS` | <https://ipapi.is/> | 1,000 queries per day, commercial use allowed |
| `PROVIDER_KEY_IPLOCATE` | <https://www.iplocate.io/> | 1,000 queries per day |
| `PROVIDER_KEY_IP2LOCATION` | <https://www.ip2location.io/> | 50,000 per month; open proxies only on free plans |
| `PROVIDER_KEY_IPHUB` | <https://iphub.info/> | 1,000 queries per day |
| `PROVIDER_KEY_IPHUNTER` | <https://www.iphunter.info/user/register> | 1,000 queries per day (as AdvancedAntiVPN states) |
| `PROVIDER_KEY_IPQS` | <https://www.ipqualityscore.com/create-account> | 5,000 queries per month, so about one full run a week |
| `PROVIDER_CONTACT_GETIPINTEL` | <https://getipintel.net/> (no account) | a real e-mail address you read, not a key; 500 queries per day, 15 a minute. A fake address gets the runner banned. |

**Plugin licence keys.** A plugin that checks nobody without the licence key of a free account gets that key in every run (METHODOLOGY 2, "Licence keys"):

| Secret | Plugin | Where |
| --- | --- | --- |
| `PLUGIN_KEY_JARVIS` | Jarvis AntiVPN | jarvisguard.com, free account; the licence key from its panel |

```sh
gh secret set PLUGIN_KEY_JARVIS -R gerolndnr/mc-antivpn-bench
```


IPHunter, IPQualityScore and GetIPIntel are the services AdvancedAntiVPN offers besides IP-API, ProxyCheck, VPNAPI and IPHub. They are queried with the settings AdvancedAntiVPN ships.

`VPNAPI_KEY` is reused. In this family keys go straight to their own service, not through the interposer; they appear in no result file.

For local runs, put the keys in `.env` (git-ignored) and pass `--env-file .env` to `docker run`.

Until 13 October 2026, plugin runs could get the keys too: only in the interposer process, with canaries in the product configurations. The secret-leakage test still writes canaries into the configurations; no provider accepts them.

## Private artifacts (`ARTIFACT_KEY`)

Every run uploads `results-public` in the clear. Three artifacts can contain volunteers' addresses (and residential VPN exits) and are encrypted before upload: `results-private` (unmasked results), `interposer-logs` (egress log) and `interposer-state` (recorded provider answers, reused with `state_from_run`). Without the `ARTIFACT_KEY` secret they are not uploaded at all.

Create the secret once in your own terminal. The value is generated and never printed:

```sh
openssl rand -base64 48 | tr -d '\n' > ~/.mc-antivpn-bench-artifact-key && chmod 600 ~/.mc-antivpn-bench-artifact-key
gh secret set ARTIFACT_KEY -R gerolndnr/mc-antivpn-bench < ~/.mc-antivpn-bench-artifact-key
```

To read one locally:

```sh
gh run download <run-id> -R gerolndnr/mc-antivpn-bench -n results-private -D private-<run-id>
openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 -pass file:$HOME/.mc-antivpn-bench-artifact-key \
  -in private-<run-id>/results-private.tgz.enc | tar xzf - -C private-<run-id>
```

## Residential VPN exits (`MYST_BENCH_REFRESH_TOKEN`, variable `RESIDENTIAL_VPN`)

The cohort `residential_vpn` (METHODOLOGY 6, `bench/p2p.py`) is drawn by the `dataset` workflow through MysteriumVPN's subscription API, with a sign-in of the bench's own. It must never be the sign-in Connection Guard's Intel Cloud harvests with: the two draw independently, and neither sees the other's exits.

1. Sign the bench in once on your machine (MysteriumVPN's activation link, approved in your browser) and keep the refresh token in a file, never in the terminal.
2. `gh secret set MYST_BENCH_REFRESH_TOKEN -R gerolndnr/mc-antivpn-bench < <that file>`
3. `gh variable set RESIDENTIAL_VPN -R gerolndnr/mc-antivpn-bench --body on` switches the cohort on; `off` (or no variable) leaves it out of the day's version.

A refresh answers with a new refresh token, and the old one stays valid (checked 30 November 2026), so the secret is not rewritten. When MysteriumVPN refuses it, the day's manifest says `the bench sign-in was refused` under `residential_vpn` and the version has no such cohort until you sign in again.

The exits' addresses are personal data (the node operators' home connections). They leave the dataset runner only in the artifact `residential-vpn-private`, encrypted with `ARTIFACT_KEY` and kept 30 days; the public file names each exit by an HMAC of its address under a key derived from `ARTIFACT_KEY`. Bench runs decrypt the artifact of the dataset run their version names (`residential_vpn.dataset_run` in its manifest).

## Bought products (`PRIVATE_PLUGINS_TOKEN`)

AdvancedAntiVPN is a paid SpigotMC plugin. Its JAR carries the buyer's SpigotMC id, so it is kept in the private repository `gerolndnr/mc-antivpn-bench-private`, release `plugins`:

| File | Content |
| --- | --- |
| `AdvancedAntiVPN-2.31.8.jar` | the JAR as downloaded from SpigotMC |
| `private.json` | `{"sha256": {"<file>": "<hex>"}, "redact": ["<buyer id>", "<nonce>", ...]}` |

CI downloads that release into `cache/private/plugins/` with a read-only token. The folder is git-ignored and not in the Actions cache. Public results are masked with the `redact` values and are withheld if one remains (`bench/private.py`). Without the secret, bought products are left out.

The token is a fine-grained personal access token:
- **Repository access:** only `mc-antivpn-bench-private`.
- **Permissions:** *Contents: Read-only*.
- **Expiry:** at most a year.

Create it at <https://github.com/settings/personal-access-tokens/new>, then run:

```sh
gh secret set PRIVATE_PLUGINS_TOKEN -R gerolndnr/mc-antivpn-bench
```

For local runs, put the two files into `cache/private/plugins/` yourself.

A new version means a new JAR and new `redact` values: upload both to the same release.
