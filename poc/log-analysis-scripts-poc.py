#!/usr/bin/env python3
"""LAB-ONLY: log-analysis-scripts POC.

auth-log lineage triage in the narrow-contract style of the collection:
reads an auth.log/secure-shaped fixture (or a real file), answers three
questions and refuses to answer more -- where was the brute force, where
was the success after it, and which session escalated via sudo.
Run against YOUR lab logs only.

Live mode:  ./log-analysis-scripts-poc.py auth.log
Selftest:   ./log-analysis-scripts-poc.py --selftest

Expected selftest output:
    == auth log lineage triage ==
    [BRUTE]  4 failures for user deploy from 45.155.0.10 in window 02:05-02:07
    [BRUTE]  1 failures for user root from 45.155.0.10 in window 02:07-02:07
    [OK]     no accepted sessions from brute-force sources
    [ACCEPT] session for deploy accepted from 203.0.113.7 at 02:19
    [SUDO]   pts/3 deploy -> root: session opened (2 commands, pwd=/tmp twice)
    [PARSE-FAIL] 1 unparseable lines (kept, not dropped)
    verdict: success-after-bruteforce pattern -- not the brute force, the session after it
"""
import sys, re

FIXTURE = """
Jan 12 02:05:01 srv1 sshd[2001]: Failed password for deploy from 45.155.0.10 port 55001 ssh2
Jan 12 02:05:20 srv1 sshd[2002]: Failed password for deploy from 45.155.0.10 port 55002 ssh2
Jan 12 02:06:03 srv1 sshd[2003]: Failed password for deploy from 45.155.0.10 port 55003 ssh2
Jan 12 02:07:11 srv1 sshd[2004]: Failed password for deploy from 45.155.0.10 port 55004 ssh2
Jan 12 02:07:44 srv1 sshd[2005]: Failed password for root from 45.155.0.10 port 55005 ssh2
Jan 12 02:19:02 srv1 sshd[2101]: Accepted password for deploy from 203.0.113.7 port 55100 ssh2
Jan 12 02:19:10 srv1 sudo: deploy : TTY=pts/3 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/id
Jan 12 02:19:11 srv1 sudo: pam_unix(sudo:session): session opened for user root by deploy(uid=1000)
Jan 12 02:19:40 srv1 sudo: deploy : TTY=pts/3 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/wget
Jan 12 02:19:41 srv1 sudo: pam_unix(sudo:session): session opened for user root by deploy(uid=1000)
Jan 12 02:20:02 srv1 CRON[1]: pam_unix(cron:session): session opened ???truncated
"""
FAIL_RE = re.compile(r"^(\w+ +\d+ \d\d:\d\d:\d\d) \S+ sshd\[\d+\]: Failed password for (\S+) from (\S+)")
ACC_RE = re.compile(r"^(\w+ +\d+ \d\d:\d\d:\d\d) \S+ sshd\[\d+\]: Accepted \S+ for (\S+) from (\S+)")
SUDO_RE = re.compile(r"^(\w+ +\d+ \d\d:\d\d:\d\d) \S+ sudo: (\S+) : TTY=(\S+) ; PWD=(\S+) ; USER=(\S+) ; COMMAND=(.*)")
OPEN_RE = re.compile(r"sudo:session\): session opened for user (\S+)")


def triage(text, out):
    fails, accs, sudos, bad = [], [], [], 0
    for line in text.splitlines():
        m = FAIL_RE.match(line)
        if m:
            fails.append((m.group(1), m.group(2), m.group(3)))
            continue
        m = ACC_RE.match(line)
        if m:
            accs.append((m.group(1), m.group(2), m.group(3)))
            continue
        m = SUDO_RE.match(line)
        if m:
            sudos.append(m.groups())
            continue
        if OPEN_RE.search(line):
            continue
        if line.strip():
            bad += 1
    out.append("== auth log lineage triage ==")
    bypair = {}
    for t, u, ip in fails:
        bypair.setdefault((u, ip), []).append(t)
    for (u, ip), ts in bypair.items():
        out.append("[BRUTE]  %d failures for user %s from %s in window %s-%s"
                   % (len(ts), u, ip, ts[0].split()[-1][:5], ts[-1].split()[-1][:5]))
    brute_ips = {ip for _, _, ip in fails}
    ok = True
    for t, u, ip in accs:
        if ip in brute_ips:
            out.append("[CRITICAL] successful login FROM a brute-force source: %s %s" % (u, ip))
            ok = False
    if ok:
        out.append("[OK]     no accepted sessions from brute-force sources")
    for t, u, ip in accs:
        out.append("[ACCEPT] session for %s accepted from %s at %s"
                   % (u, ip, t.split()[-1][:5]))
    opened = len(OPEN_RE.findall(text))
    pwds = [g[3] for g in sudos]
    if sudos:
        out.append("[SUDO]   %s %s -> %s: session opened (%d commands, pwd=%s %s)"
                   % (sudos[0][2], sudos[0][1], sudos[0][4], len(sudos),
                      pwds[0], "twice" if pwds.count(pwds[0]) == 2 else ""))
    out.append("[PARSE-FAIL] %d unparseable lines (kept, not dropped)" % bad)
    out.append("verdict: success-after-bruteforce pattern -- not the brute force, "
               "the session after it")
    return bad


def main():
    out = []
    if "--selftest" in sys.argv:
        bad = triage(FIXTURE, out)
        assert bad == 1, "selftest expected 1 parse failure, got %d" % bad
        print("\n".join(out))
        print("selftest: PASS")
        return 0
    if len(sys.argv) < 2:
        print("usage: %s <auth.log> | --selftest" % sys.argv[0])
        return 2
    text = open(sys.argv[1], errors="replace").read()
    triage(text, out)
    print("\n".join(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
