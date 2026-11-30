# LAB-002: SSH Brute-Force Detection in Splunk (and Comparison with Wazuh)

## Objective
Load the SSH logs from `ubuntu-server` into Splunk, validate the ingestion, and rebuild the brute-force detection from IR-002 with SPL searches and a dashboard, then compare the result with Wazuh.

## Environment

| Item | Detail |
|---|---|
| Splunk | Splunk Enterprise 10.4.1 on the Kali VM |
| Data | Export of the SSH service journal from `ubuntu-server` (`journalctl -u ssh -o short-iso`), copied with `scp`; 704 lines |
| Index / sourcetype / host | `main` / `ssh_journal` (custom) / `ubuntu-server` |
| Time zone | Splunk displays UTC (see Ingestion notes) |

## Ingestion and validation

| Check | Result |
|---|---|
| Lines in file vs Splunk events | 704 lines vs **674 events** |
| Explanation | 30 `-- Boot ... --` separator lines (written by `journalctl` at reboots) have no timestamp, so Splunk merged each into the event above |
| Proof nothing was lost | Sum of `linecount` over all events = **704** |
| Failed logins | Splunk **121** = `grep -c "Failed password"` **121** |
| Timestamps | Parsed correctly from the ISO format with UTC offset |

**Time zone:** Splunk first displayed New York time. The preferences page would not save, and the Settings menu had no Users section, so I changed the Kali VM's time zone to UTC and restarted Splunk, which made the display UTC.




## Reproducing IR-002 (Oct 22, 18:00 to 18:10 UTC)

| Tool | Result |
|---|---|
| Server log | 24 failed passwords, 6 each for admin, oracle, root, test |
| Wazuh | 24 relevant log lines, shown as 48 alerts (duplicate ingestion, see FINDING-001) |
| **Splunk** | **24 events, 6 each** |

## Detection logic

**Fixed 5-minute buckets** (`bin _time span=5m`, then count failures per source and bucket):

| Bucket (UTC) | Source | Failures | Distinct users |
|---|---|---|---|
| 18:00 | 192.168.56.106 | 11 | 2 (admin, root) |
| 18:05 | 192.168.56.106 | 13 | 3 (oracle, root, test) |

**Sliding 5-minute window** (`streamstats time_window=5m`): peak of **22 failures**.

| | Fixed buckets | Sliding window |
|---|---|---|
| Peak failures seen | 13 | **22** |
| Can a burst be split at a boundary? | Yes (root's six failures were split across two buckets) | No |

A threshold of 15 failures in 5 minutes would have **missed** this attack with fixed buckets and **caught** it with the sliding window. The distinct-user count separates brute force  from password spraying.

## Dashboard: SSH Brute Force Monitor

| Panel | Search idea | What it showed |
|---|---|---|
| Failed logins per day | `timechart span=1d count` | The tallest bar (24) matches IR-002; other bars match my later test runs |
| Top source IPs | `top limit=10 src_ip` | `192.168.56.106` (Kali) and `127.0.0.1` (the server itself) |
| Top targeted accounts | `top limit=10 user` | Dominated by two local tests (`wronguser`, `fakeuser`) |
| Top targeted accounts, remote only | Same, with `where src_ip!="127.0.0.1"` | **67** failures: test 15, admin 14, root 9, oracle 9, dupetest3 9, dupetest2 6, dupetest 3, timetest1 and timetest2 1 each |

Of 121 failed logins, 54 came from the server itself.


 ![panel](../evidence/panel1.png)




 ![panel2](../evidence/panel2.png)






## Splunk and Wazuh compared (from this lab)

| | Wazuh | Splunk |
|---|---|---|
| Data injection | Agent on the host, live | Exported file uploaded manually (not live monitoring) |
| Detection | Ready-made rules (e.g. 5710, 5712) | Searches I wrote, with control over window and threshold |
| Counts in this lab | 48 alerts for 24 log lines until the duplicate source was removed | 24 events, because the file was loaded once |
| Timestamps | Stamped by the manager's clock (offsets measured in FINDING-002) | Read from the log's own UTC timestamps |
| Strength | Detects as it happens, with context such as MITRE tags | Flexible analysis and dashboards on any field |
| Limitation | Rule behavior is partly fixed | Needs a live feed to detect in real time |

## Searches used

```
# count and reconcile
index=main sourcetype=ssh_journal | stats count, sum(linecount) as total_lines

# failed logins by account in a time window
index=main sourcetype=ssh_journal "Failed password" earliest="10/22/2026:18:00:00" latest="10/22/2026:18:10:00" | rex "Failed password for (?:invalid user )?(?<user>\S+) from (?<src_ip>\S+) port (?<src_port>\d+)" | stats count by user

# fixed-bucket burst detection
... | bin _time span=5m | stats count as failures, dc(user) as distinct_users, values(user) as usernames by _time, src_ip | where failures >= 5 | sort - failures

# sliding-window burst detection
... | sort 0 _time | streamstats time_window=5m count as failures_5m by src_ip | stats max(failures_5m) as peak_failures_5m by src_ip

# did any login succeed?
index=main sourcetype=ssh_journal "Accepted" | rex "Accepted (?<method>\S+) for (?<user>\S+) from (?<src_ip>\S+) port (?<src_port>\d+)" | table _time, method, user, src_ip, src_port

# remote sources only
... | where src_ip!="127.0.0.1" | top limit=10 user
```

## Limits
- Data came from one lab server and my own simulated attacks.
- File upload is not live detection; a forwarder would be needed for real-time use.
- Thresholds are placeholders and were not tuned on real traffic.
- The KV Store problem and the time-zone preferences page were not resolved.

## Lessons learned
1. Reconcile counts at ingestion: 704 lines were 674 events plus 30 separators, and the line total proved nothing was lost.
2. The way you cut time changes what you see: the same burst peaked at 13 or 22 depending on fixed buckets versus a sliding window.
3. Separate local from remote sources, so loopback noise does not hide the real pattern.
4. After failures, always check for a success, and check whether it came from the same source.
5. An empty result is often a wrong time range, not an absence of events.
6. Two tools agreeing on a count (Splunk and the server log) is how you trust a search.
