# Log analysis scripts: incidents are won by whoever answers the lineage question first

Incidents are decided in the first hours, and the first hours are a collision between a specific question and a very large pile of logs. The scripts in this collection exist for exactly that collision: fast triage over the log formats I meet most in incidents and assessments -- Windows event exports, Linux auth logs, proxy logs, VPN logs -- built to answer questions rather than to parse everything. The design philosophy is the opposite of the universal-parser instinct: a narrow contract, executed fast, is worth more in a bridge call than a comprehensive tool that takes an hour to point at the data.

## The lineage question is the question

Every account compromise investigation starts with the same sentence: where else did this identity go? win_evtx_triage.py exists because answering it manually across an EVTX-sized export of Security events is an afternoon of event-viewer archaeology. The script reconstructs account lineage from a starting account or host through the logon chains that matter -- 4624 successful logons, 4625 failures, 4648 explicit-credential use, 4672 administrative assignment -- and produces the movement narrative the investigation actually needs: which hosts this identity touched, which identities touched this host, and in what order. The logon-type split matters as much as the event IDs: type 10 (RemoteInteractive) means an RDP session with cached-credential exposure, type 3 (Network) means credentials flowed across the wire where NTLM relay and Kerberos interception live, and type 9 (NewCredentials) means somebody ran `runas /netonly` -- a behavior that almost never appears in a legitimate workflow and almost always appears in operator tradecraft. The second-order meaning is about what lineage turns logs into. A list of events is data; a lineage is a story, and stories are what you can act on in a bridge call and defend in a post-incident review. Every tool in this collection is ultimately a lineage machine for some artifact: accounts, sessions, or bytes. Getting the raw events out first is the one step that must not be improvised:

```
# export once, parse everywhere -- the exports are the investigation's raw material
wevtutil epl Security E:\ir\DC01-security.evtx "/q:*[System[(EventID=4624 or EventID=4625 or EventID=4648 or EventID=4672)]]"
wevtutil epl Security E:\ir\WS0421-security.evtx "/q:*[System[(EventID=4624 or EventID=4625 or EventID=4648 or EventID=4672)]]"
```

## Linux auth logs are narratives in disguise

auth_log_summary.py parses auth.log and secure formats for brute-force windows, accepted-session mapping, and sudo lineage. The sudo lineage is the part that earns its place: a stack of sudo invocations is noise until you see which session escalated to which account to run which command, and that chain is the difference between "there was sudo activity" -- useless -- and "this session became this account and deployed this change" -- the incident. The mechanics it keys on: `pam_unix(sudo:session): session opened for user root` lines joined backward to the `pam_sss`/`pam_unix` authentication of the originating session, plus `user=user, tty=pts/3, pwd=/tmp` command records that place the escalation in a specific shell on a specific path. The brute-force windowing matters too, but honestly less than people expect: by the time you are reading auth logs, the brute force is usually the least interesting thing that happened. The interesting thing is the successful session that came after it -- the `Accepted password for deploy from 45.155.x.x` buried under ten thousand failures -- and tools that only count failures miss exactly that.

## Impossible travel is a hypothesis, not a verdict

vpn_geomap.py maps VPN logins per user over time, and it ships with an honest lesson built in: naive impossible-travel detection manufactures noise at industrial scale. Shared corporate NAT makes one office "travel" between cities. Carrier-grade NAT does the same for mobile users -- a real issue in a telecom environment, where entire provinces share egress pools. Geolocation databases drift, and a geolocation API updating mid-week can make a stationary user teleport. The script therefore exposes its confidence rather than asserting its verdict, with configurable thresholds and the reasoning in the output:

```
$ python vpn_geomap.py --vpn vpn-2026-11.csv --min-speed 900 --confidence high -o json
{"user": "svc-backup", "a": {"ts": "2026-11-28T02:11Z", "ip": "10.4.9.1",
  "geo": "Tehran, IR"}, "b": {"ts": "2026-11-28T02:19Z", "ip": "81.31.x.x",
  "geo": "Istanbul, TR"}, "implied_kmh": 2140.0, "confidence": "high",
  "note": "service account with no travel history; 8-min gap between logins"}
```

The service-account case is the pattern that earns its keep: a human logging in from two countries is noise until proven otherwise, but a service account with zero travel history logging in from a new country is a signal from the first packet. The second-order point is a general one about anomaly detection on identity data: the anomalies that matter sit on top of an environment's legitimate weirdness, and tooling that does not model that weirdness produces alerts the analysts learn to ignore -- which is worse than no tooling, because it trains disbelief in the exact channel a real compromise will arrive through.

## Volume queries are exfiltration triage

proxy_top.py produces top-N by host, user, and volume with category flags, and it is the fastest exfiltration triage I know. Data theft has a shape -- an unusual outbound volume, an archive-heavy content mix (`application/zip`, `application/x-tar`, `application/octet-stream` dominating the content-type breakdown), a destination outside the organization's category baseline -- and that shape falls out of a top-by-volume query in minutes without any signature at all. The narrow-contract design pays here: the question "who moved the most bytes, where" needs no parsing sophistication, and answering it in minutes during an active incident buys options that an elegant deep analysis delivered tomorrow does not.

## The joins are where the incident appears

The reason vpn_geomap and proxy_top live in the same collection is that they answer complementary halves of the same question. VPN logs tell you who entered and from where; proxy logs tell you what they did once inside. An investigation that reads only VPN telemetry knows the session existed; an investigation that joins the two knows what the session was for. The join is also where the honest anomalies surface: a short VPN session with heavy archive-outbound proxy volume is a far stronger exfiltration hypothesis than either signal alone, and the cross-source correlation is exactly what timeline_merge.py exists to make cheap. The same join logic applies to the Windows side: a 4624 type 3 against a host with no corresponding 4768/4769 Kerberos traffic for that account in the DC logs is the fingerprint of NTLM usage -- and NTLM usage in an environment that believes Kerberos-only is a policy reality worth knowing about. The second-order point is about data-silo economics: most organizations own both log sources and investigate neither jointly, because the tools live in different teams. The join costs almost nothing technically and almost everything organizationally, which is the most common shape a security gap takes.

## What each artifact can and cannot tell you

The honest limits, which the tool docs carry next to every parser:

| Log source | What it proves | What it cannot prove | First pivot |
|---|---|---|---|
| Windows Security 4624 | A logon occurred, type + source | Who held the keyboard | Pair with 4768/4769 at DC |
| Sysmon Event ID 1 | Exact process lineage + hash | Intent, or what ran in memory | Follow IDs 3/11/13 |
| auth.log sudo chain | Who became whom, from where | What changed as a result | Join with file/config audit |
| VPN + geo | Session origin claim | True location (NAT, VPN-over-VPN) | Correlate with proxy actions |
| Proxy top-by-volume | Bytes moved, destinations | Whether content was sensitive | Content inspection on candidates |

Everything chains: every script takes -o json, the JSON shapes are stable across versions because pipelines depend on them, and timeline_merge.py merges the outputs into one normalized timeline with source tagging. Every script treats malformed lines as data -- logged, counted, and surfaced rather than silently dropped, because the line that fails to parse is statistically the one that matters. A field note from engagements: on more than one incident the decisive record was a single parse-failure line -- a truncated 4688 process-creation event whose surviving fragments named the wrong-but-real executable -- and finding it depended on the failure counter existing at all. Tools designed as endpoints get rewritten every incident; tools designed as links get reused for years.

Triage tooling should answer the question in the room, not parse the world. A narrow script that turns four gigabytes of EVTX into a lineage in two minutes is worth more to an incident than a platform still loading its dashboards.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
