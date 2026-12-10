# Log analysis scripts: incidents are won by whoever answers the lineage question first

Incidents are decided in the first hours, and the first hours are a collision between a specific question and a very large pile of logs. These scripts exist for that collision: fast triage over the formats I meet most -- Windows event exports, Linux auth logs, proxy logs, VPN logs -- built to answer questions rather than parse everything. The design philosophy is the opposite of the universal-parser instinct: a narrow contract, executed fast, beats a comprehensive tool that takes an hour to point at the data.

## The lineage question is the question

Every account compromise investigation starts with the same sentence: where else did this identity go? win_evtx_triage.py exists because answering it manually across an EVTX-sized export is an afternoon of event-viewer archaeology. The script reconstructs lineage through the logon chains that matter -- 4624 logons, 4625 failures, 4648 explicit-credential use, 4672 admin assignment -- and produces the movement narrative: which hosts this identity touched, which identities touched this host, and when. The logon-type split matters as much as the event IDs: type 10 (RemoteInteractive) means an RDP session with cached-credential exposure, type 3 (Network) means credentials crossed the wire where NTLM relay and Kerberos interception live, and type 9 (NewCredentials) means somebody ran `runas /netonly` -- almost never legitimate, almost always operator tradecraft. A list of events is data; a lineage is a story, and stories are what you can act on in a bridge call and defend in a review. Every tool here is ultimately a lineage machine for some artifact: accounts, sessions, bytes. Getting the raw events out first is the one step that must not be improvised:

```
# export once, parse everywhere -- the exports are the investigation's raw material
wevtutil epl Security E:\ir\DC01-security.evtx "/q:*[System[(EventID=4624 or EventID=4625 or EventID=4648 or EventID=4672)]]"
wevtutil epl Security E:\ir\WS0421-security.evtx "/q:*[System[(EventID=4624 or EventID=4625 or EventID=4648 or EventID=4672)]]"
```

## The half-life of a log line

The model deciding what to collect first is the half-life of a log line: every source has a clock after which it is gone or degraded, and collection order follows the shortest half-life first. Local Windows Security logs on a busy DC are shortest -- tens of thousands of authentications an hour rotate the default 20 MB log in hours; by the bridge call, day-zero evidence may be gone. Memory is shorter still, gone at reboot. The middle tier is forwarded telemetry -- SIEM copies, syslogs -- living as long as the retention license, hence the parallel export from the central store is not optional. Longest half-life: offline sources -- PCAP archives, EVTX backup tapes, cloud audit logs with 180-day-to-1-year floors (Microsoft 365's Unified Audit Log: 180 days standard, a year on E5). The model explains a failure every responder has lived: the team spending the first hour on the longest-half-life sources while the shortest rotate out from under them. The order: freeze the volatile (memory, live process state), then export the shortest-half-life logs with an explicit query filter -- a filtered pull of 200 MB finishes in minutes while an unfiltered 8 GB pull is still running when the log it reads rotates. Every minute of collection indecision is paid for in the shortest half-life in the room.

## The operator decision path from alert to lineage

Where do you start when the alert gives you one host and no story? The tree has two bad branches everyone walks at least once. Fork one: start at the alerted host or the identity? The tempting option is the host -- the alert names it, the artifact is concrete. Usually the wrong turn: on an identity-driven intrusion the host is where the attacker landed, not where the story started -- the account's lineage across the 4624 chain almost always predates the flagged host. Right order: identity first for compromise alerts (the full logon graph, an hour of work), host first only for malware-shaped alerts where an implant is the protagonist. Fork two: wide or deep? Right shape: depth-first along the confirmed lineage, wide only at its edges. Fork three: trust the geo verdict on the VPN login? Tempting -- Tehran to Istanbul in eight minutes is impossible, case closed. Wrong turn: the verdict is the tool's confidence, not the truth, and shared-NAT and carrier-grade-NAT cases make a verdict out of noise at industrial scale. Correct consumption is hypothesis-with-confidence; the pivot is behavioral -- what did that session do in the proxy logs. Each fork trades bridge-call hours, and the wrong branches all share one property: they feel like progress because they produce artifacts.

## Linux auth logs are narratives in disguise

auth_log_summary.py parses auth.log and secure formats for brute-force windows, accepted-session mapping, and sudo lineage. The sudo lineage earns its place: a stack of sudo invocations is noise until you see which session escalated to which account to run which command -- the difference between "there was sudo activity" (useless) and "this session became this account and deployed this change" (the incident). The mechanics it keys on: `pam_unix(sudo:session): session opened for user root` lines joined backward to the originating session's `pam_sss`/`pam_unix` authentication, plus `user=user, tty=pts/3, pwd=/tmp` command records placing the escalation in a specific shell on a specific path. Brute-force windowing matters too, but less than people expect: by the time you are reading auth logs, the brute force is usually the least interesting thing that happened. The interesting thing is the successful session after it -- the `Accepted password for deploy from 45.155.x.x` buried under ten thousand failures -- and tools that only count failures miss exactly that. The arithmetic is worth internalizing anyway: 10,000 failures against SSH at even 5 attempts per second is 33 minutes of noise, accumulating daily on internet-facing hosts from botnets alone -- which is why failure-count alerts without success-correlation are among the most ignored alerts in existence.

## Impossible travel is a hypothesis, not a verdict

vpn_geomap.py maps VPN logins per user over time and ships with an honest lesson built in: naive impossible-travel detection manufactures noise at industrial scale. Shared corporate NAT makes one office "travel" between cities. Carrier-grade NAT does the same for mobile users -- a real issue in a telecom environment, where entire provinces share egress pools. Geolocation databases drift; an API updating mid-week can make a stationary user teleport. The script therefore exposes confidence rather than asserting a verdict, with configurable thresholds and the reasoning in the output:

```
$ python vpn_geomap.py --vpn vpn-2026-11.csv --min-speed 900 --confidence high -o json
{"user": "svc-backup", "a": {"ts": "2026-11-28T02:11Z", "ip": "10.4.9.1",
  "geo": "Tehran, IR"}, "b": {"ts": "2026-11-28T02:19Z", "ip": "81.31.x.x",
  "geo": "Istanbul, TR"}, "implied_kmh": 2140.0, "confidence": "high",
  "note": "service account with no travel history; 8-min gap between logins"}
```

The speed number deserves its arithmetic: 2,140 km/h over an 8-minute gap is implied distance over implied time, and the 900 km/h threshold sits above any commercial flight's cruise speed (roughly 850-900) -- below it, a redeye plus a hotel login is a false positive; above it, dual-session or session-theft territory. The service-account case earns its keep: a human logging in from two countries is noise until proven otherwise; a service account with zero travel history in a new country is a signal from the first packet. The general point about anomaly detection on identity data: the anomalies that matter sit atop the environment's legitimate weirdness, and tooling that does not model it produces alerts analysts learn to ignore -- worse than no tooling, because it trains disbelief in the channel a real compromise arrives through.

## Volume queries are exfiltration triage

proxy_top.py produces top-N by host, user, and volume with category flags, and is the fastest exfiltration triage I know. Data theft has a shape -- unusual outbound volume, archive-heavy content mix (`application/zip`, `application/x-tar`, `application/octet-stream` dominating), a destination outside the category baseline -- and that shape falls out of a top-by-volume query in minutes, signature-free. The narrow-contract design pays: "who moved the most bytes, where" needs no parsing sophistication, and answering it in minutes buys options a deep analysis delivered tomorrow does not.

## The joins are where the incident appears

vpn_geomap and proxy_top live in the same collection because they answer complementary halves of one question. VPN logs tell you who entered and from where; proxy logs tell you what they did inside. An investigation reading only VPN telemetry knows the session existed; joining the two knows what it was for. The join is also where honest anomalies surface: a short VPN session with heavy archive-outbound proxy volume is a far stronger exfiltration hypothesis than either signal alone, and timeline_merge.py makes that correlation cheap. The same logic applies on the Windows side: a 4624 type 3 against a host with no corresponding 4768/4769 Kerberos traffic for that account is the fingerprint of NTLM usage -- and NTLM usage in an environment that believes Kerberos-only is a policy reality worth knowing. The rest is data-silo economics: most organizations own both sources and investigate neither jointly because the tools live in different teams. The join costs nothing technically and almost everything organizationally -- the most common shape a security gap takes.

## What each artifact can and cannot tell you

The honest limits, which the tool docs carry next to every parser:

| Log source | What it proves | What it cannot prove | First pivot |
|---|---|---|---|
| Windows Security 4624 | A logon occurred, type + source | Who held the keyboard | Pair with 4768/4769 at DC |
| Sysmon Event ID 1 | Exact process lineage + hash | Intent, or what ran in memory | Follow IDs 3/11/13 |
| auth.log sudo chain | Who became whom, from where | What changed as a result | Join with file/config audit |
| VPN + geo | Session origin claim | True location (NAT, VPN-over-VPN) | Correlate with proxy actions |
| Proxy top-by-volume | Bytes moved, destinations | Whether content was sensitive | Content inspection on candidates |

Everything chains: every script takes -o json, JSON shapes are stable because pipelines depend on them, and timeline_merge.py merges outputs into one normalized timeline with source tagging. Every script treats malformed lines as data -- logged, counted, surfaced rather than dropped, because the line that fails to parse is statistically the one that matters. On more than one incident the decisive record was a single parse-failure line -- a truncated 4688 whose fragments named the wrong-but-real executable -- found only because the failure counter existed. Tools designed as endpoints get rewritten every incident; tools designed as links get reused.

## Failure modes and how they announce themselves

Failure one: the EVTX export opens but the timeline comes back empty. Usual cause: an audit-policy gap -- "Audit Logon Events" disabled years ago, or success auditing enabled only on DCs, not the member servers pulled. The tell: a clean parse with a suspiciously low count on a busy host. Wrong recovery: conclude the account never logged on anywhere. Right recovery: query audit policy (`auditpol /get /category:*`) before trusting any absence, and widen to 4768/4769 DC events, which survive when host auditing does not. Failure two: the merged timeline has events out of order by hours. Clock skew -- an unmonitored host drifted 90 minutes, or two sources disagreeing about UTC versus local. Wrong recovery: sort and move on; right recovery: normalize every source's timezone explicitly at parse time and sanity-check against one event visible in two sources -- a skewed timeline quietly rewrites causality, and every conclusion downstream of "A before B" inherits the error. Failure three: the parse-failure counter spikes past ten percent of lines. Usually a format change -- a new Sysmon config, a vendor update inserting fields -- and the wrong recovery is grepping around it; the right one is sampling ten failed lines and updating the parser, because the format change means historical baselines are comparing two log grammars. Failure four, the one that burns people most: trusting the 4624 source IP for a type 3 logon without checking whether it is the client or an intermediary -- a jump host or load balancer turns every arrow into a lie. The habit that catches it: before publishing a lineage, walk one hop of each arrow against a second artifact, and publish only arrows that survive.

Triage tooling should answer the question in the room, not parse the world. A narrow script turning four gigabytes of EVTX into a lineage in two minutes is worth more to an incident than a platform still loading its dashboards.


## The dialectic: narrow tools versus the platform nobody argues with

The tension underneath this collection is real, and both sides deserve their say. The platform position: every script here is a toy a mature SIEM or EDR replaces -- queries over forwarded telemetry, entity graphs, UBA baselines -- and a private toolkit fragments the investigation, produces unshared knowledge, dies with its author. That position is right whenever telemetry is actually forwarded, retained, and queryable at incident speed -- exactly what fails in most incidents I join: the SIEM license excludes the VPN logs, the EDR covers half the fleet, the DC logs rotated before anyone logged in. The narrow-tool position: incidents are decided by time-to-first-answer, and a 200-line script with a stable JSON contract on the analyst's laptop beats a platform still authenticating. Both are correct, so the resolution is layering: the scripts define the question grammar (lineage, half-life, confidence, joins), the platform implements it over live telemetry where it can, and the scripts stay as ground truth keeping it honest -- when the two disagree about a 4624 chain, the export wins. A team owning its question grammar can absorb any tool; one that only knows the dashboard inherits its blindness.

## End-to-end trace: one alert to a defensible narrative in ninety minutes

A concrete run shows the collection working as a system. Intake: a VPN alert -- service account `svc-backup` authenticated from Tehran at 02:11, Istanbul at 02:19. Fork one taken correctly: identity first -- a service account, no travel history. Phase one, half-life triage: memory and live state on the VPN concentrators frozen (shortest clock), concentrator local logs exported before rotation, SIEM-persisted VPN and proxy stores queried in parallel. Phase two, lineage: `vpn_geomap.py` confirms the dual session at 2,140 km/h implied, confidence high -- and the decisive detail: 8 minutes between logins on one concentrator means both sessions were plausibly live simultaneously. Session theft, not travel. Phase three, the join: `proxy_top.py` scoped to that session shows 6.1 GB outbound to one uncategorized host, `application/zip` dominating. Phase four, Windows: `timeline_merge.py` merges the VPN sessions with DC 4624/4768 exports; the type 3 logons for `svc-backup` map to a jump host -- an intermediary, caught before publishing because the lineage walk checks one hop per arrow. Phase five, the narrative: "credential theft at 02:11, attacker session 02:19, 6.1 GB staged-archive exfiltration by 02:40, jump-host lateral movement" -- one paragraph, every arrow sourced to two artifacts, written at 03:30. Ninety minutes, four scripts, zero dashboards, a story that survives review.

## Actor tiers and what each one leaves in the logs

The collection reads different adversaries differently, and the tooling follows the tier. Tier one, the commodity botnet: thousands of 4625 failures from rotating residential IPs, maybe one success against a weak local account -- `auth_log_summary.py`'s failure-window plus success-correlation is built for this tier, and its most valuable output is proving the brute force was NOT the incident. Tier two, the credential intruder: valid logons, plausible hours, impossible geography -- invisible to failure counting, visible only to the behavioral join (VPN session versus proxy behavior versus baseline), which is why the collection's center of gravity is lineage rather than signatures. Tier three, the persistence operator: `runas /netonly` (type 9), new service installs (7045), scheduled task registration -- type 9 is the quiet tell this collection keys on, because almost no legitimate workflow produces it and almost every operator's tradecraft does. Tier four, the state-aligned actor: artifacts minimized, timestamps within expected bands, movement through intermediaries that poison source-IP fields -- against this tier the honest-limits table becomes the plan: no single artifact proves anything, every claim needs a two-source join, and the parse-failure counter matters more than ever because the manipulated line is statistically the one that fails. The design rule across tiers: assume the log is lying until a second source agrees, because every tier above the first is counting on your trusting it.

## Detection engineering: rules the collection's outputs should feed

The scripts are incident tools, but their outputs define the rules that make the next incident faster. The core pair:

```
# Success-after-brute-force: the alert everyone ignores, written correctly
index=auth (source="*auth.log" OR source="*secure")
| bin _span=5m | stats count(eval(result="failure")) as fails,
        count(eval(result="accepted")) as ok by src, user, _time
| where fails > 50 AND ok > 0

# Dual-live-session VPN: same user, overlapping or near-overlapping sessions, distinct geos
index=vpn | sort user, _time
| streamstats window=2 global=f current=t by user
| where geo_change AND session_gap_minutes < 15 AND service_account="true"
```

In prose: success-after-brute-force is the canonical ignored alert, and the correct form is not a threshold but the ratio -- failures then a success from the same source inside the window is the compromise signature; the dual-live-session rule inherits `vpn_geomap.py`'s honesty by requiring the gap and account class in the logic, not a raw speed number; the type 9 rule (NewCredentials from an interactive session) barely needs tuning because legitimate occurrences are so rare -- every firing deserves a look; and the parse-failure-rate rule is the meta-detection: when the counter spikes, a format change or manipulation is underway -- that alert has caught things content rules never would. Each rule is validated against the scripted trace -- the svc-backup scenario fires all four in sequence -- because a detection suite built from an incident replay is one the analysts have already seen work.

## What I would hunt next

Working the collection against a live estate, the queue: First, the audit-policy sweep: `auditpol /get /category:*` across a sample of member servers -- failure mode one is discovered in ten minutes on a Tuesday instead of at 2 a.m. in an incident, and every gap found is a finding with a fix attached. Second, the retention inventory: actual sizes and rotation for Security.evtx, auth logs, and VPN concentrator logs -- most estates discover the DC Security log rotates in under three hours, reframing every "we would have seen it" claim in the last risk assessment. Third, the service-account travel baseline: run `vpn_geomap.py` over ninety days for every non-human account -- the svc-backup pattern is never unique, and the output is a shortlist of accounts with anomalous geography and no travel history: a hunting list and the baseline the future detection needs. Fourth, the join rehearsal: pick one benign day, pull VPN and proxy logs, run the full merge, and time the join on real volumes -- the drill finds format surprises and timezone mismatches while nothing is on fire. Fifth, the parse-failure census: run every parser over thirty days of each source and read the distributions -- each format drift found now is a silent evidence gap that never happens later. Each item is one quiet session with an artifact at the end -- the collection's whole ethic: tools as links, evidence as exports, the lineage question answered before the room needs it.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
