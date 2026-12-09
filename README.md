# Log Analysis Scripts

Fast triage scripts for the log formats I meet most in incidents and assessments: Windows event exports, Linux auth logs, proxy logs, and VPN logs. They are built for the first hours, when the question is specific and the data is large, and they answer questions rather than parse everything.

## Scripts

win_evtx_triage.py triages Windows Security logs: logon patterns, the 4624/4625/4648/4672 chains, and account lineage reconstruction from a starting account or host. The lineage reconstruction is the reason it exists, because "where else did this identity go" is the first question of every account compromise and answering it manually across an EVTX export is an afternoon. auth_log_summary.py parses Linux auth.log and secure formats: brute-force windows, accepted-session mapping, and sudo lineage, with the lineage part being what turns a log file into a narrative. proxy_top.py produces top-N by host, user, and volume with category flags, and it is the fastest exfiltration triage I know: an archive-outbound pattern falls out of a top-by-volume query in minutes. vpn_geomap.py maps VPN logins per user over time for impossible-travel analysis, with configurable thresholds and an honest lesson built in about why naive impossible-travel flags noise: shared corporate NAT, mobile carrier NAT, and geolocation database drift all manufacture travel that never happened, and the script exposes its confidence rather than asserting its verdict. timeline_merge.py merges multiple sources into one normalized timeline with source tagging, and it is the tool the others chain into.

## Design principles

Parse only what the triage question needs: full-parsing tools exist and are good at what they do, but these scripts answer questions, and a narrower contract is what makes them fast. Every script takes -o json, so everything chains into the timeline tool, and the JSON shapes are stable across versions because pipelines depend on them. Timezone handling is explicit and stated in the output, because timezone drift is the silent killer of incident timelines: two sources an hour apart will happily produce a timeline where the exfiltration precedes the initial access, and I have watched an investigation chase exactly that artifact.

## Performance

Streaming parsing throughout, tested on multi-GB logs: no full-file loads, because the files that matter in incidents are the ones that do not fit in memory. The scripts progress-report by default when attached to a terminal and stay quiet when piped, which keeps them usable both interactively and in pipelines.

## Use context

Incident triage and assessment evidence extraction. Pair them with your SIEM for the long game; use these for the first hours, when the SIEM's coverage is still an open question and the raw logs are the ground truth. The scripts are deliberately dependency-light so they run on the evidence host itself, because moving evidence to a comfortable analysis machine is not always possible and sometimes not permitted.

## Scope and authorization

Use against logs you are authorized to access and analyze, whether as the environment's own team or under an engagement's evidence-handling rules. Outputs can contain sensitive identities and addresses by design; handle them under the same rules as the source logs, and the redaction habits from the reporting toolkit apply to anything that leaves the analysis boundary.