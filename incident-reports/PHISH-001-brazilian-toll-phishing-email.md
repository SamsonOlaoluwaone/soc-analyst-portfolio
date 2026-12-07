# PHISH-001: Phishing Email Impersonating a Brazilian Digital Toll Service

| Field | Detail |
|---|---|
| **Type** | Phishing email analysis (static; nothing was opened or visited) |
| **Sample** | `sample-10000.eml` from the public Phishing Pot research collection (recipient anonymized by the collection) |
| **Date received (UTC)** | Tue, 14 Apr 2026, 12:58:37 |
| **Claimed sender** | "Pedagio Digital" (a digital toll service), Brazil |
| **Subject (translated)** | "Your CNH may be scored - see your vehicle's pending issues - ID: 528267521" |
| **Delivery** | Microsoft's filters rated it spam (SCL 9) and routed it to Junk |
| **MITRE ATT&CK** | T1566.002 Phishing: Spearphishing Link (T1204.001 User Execution: Malicious Link, if a user clicked) |
| **Severity** | Low (filtered to Junk; no known clicks). Would rise if clicks are found. |
| **Verdict** | **Phishing, high confidence** |

## Summary
This email pretends to be a Brazilian digital toll service warning that unpaid tolls will be reported to the traffic authority (DETRAN), causing a fine and license points. It pressures the reader to click a button, "Check My License Plate Now", whose link hides its real destination behind a fake `microsoft.com` username.

## Method
All work was static. I read the email as text, listed links in defanged form, looked up public records, and read saved reports from VirusTotal and urlscan.io. I did **not** click any link, open any attachment, or visit the destination.

## Evidence

| # | Finding | What we observed | Why it matters | How found |
|---|---|---|---|---|
| 1 | Sender domain has no valid ending | `From: Pedagio Digital <consultardebitos@pedagiodigital474073043>`. The text after the `@` has no ending such as `.com` or `.br`. | A real company sends from a real domain. An address like this cannot be looked up, verified, or replied to. The display name is the only part that sounds official. | Read the `From` header |
| 2 | Reply-To has the same problem | `Reply-To: suporte@notificacoes` (no ending either) | Replies cannot be delivered. The email does not want a conversation; it wants a click. | Read the headers |
| 3 | First server introduced itself as "this computer" | Bottom `Received` line: `from [127.0.0.1] (20.226.48.216)` | `127.0.0.1` means "this computer". A real mail server announces a proper name. This suggests a throwaway sending tool. The address the receiving server recorded (`20.226.48.216`) is more trustworthy than the name the sender announced. | Read the `Received` lines from bottom to top |
| 4 | Sender is a rented cloud server | `20.226.48.216` belongs to `20.192.0.0/10`, NetName MSFT, Microsoft Corporation, US | Ownership of an address range is not authorship of the email: Microsoft rents servers to anyone. A Brazilian toll service would not normally send from an anonymous cloud server. Microsoft's whole range cannot be blocked without breaking legitimate services. | `whois` lookup |
| 5 | No sender authentication at all | `spf=none`, `dkim=none (message not signed)`, `dmarc=none` | `none` means nothing was set up to check, not a failed check. A made-up domain cannot publish such records. The sender never tried to prove who it was. (A pass would not prove safety either.) | Read the `Authentication-Results` header |
| 6 | Bulk-mailer markers | `X-Mailer: Custom Mailer v1.0`; HTML-only body; anonymous sender (`AuthAs: Anonymous`) | Typical of mass-mailing tools, not of a company's normal mail system | Read the headers |
| 7 | Link hides its real destination | Button text "Consultar Minha Placa Agora" points to `hxxps://microsoft[.]com-183401932pedagio@pdigital6-917444234705[.]southamerica-east1[.]run[.]app` | Everything before the `@` is a fake username that browsers ignore. The real host is after the `@`: `pdigital6-917444234705.southamerica-east1.run.app`, a page hosted on Google's cloud service. The `microsoft.com` text exists only to deceive a quick glance. | Extracted links with a short script and defanged them |
| 8 | No attachment | One MIME part (`text/html`), no attachments, no `filename` markers | The attack depends only on the link, so the response focuses on blocking the link and warning users | Listed MIME parts and searched for attachment markers |
| 9 | Pressure and false authority | Body (translated): unpaid tolls will be sent to DETRAN; R$195.23 fine, 5 license points; "Free, no registration, immediate result". Two different reference numbers (subject 528267521; body 183401932), and the body number also sits in the fake link. | Authority, fear, and reassurance push a quick click. Brazilian clues (R$, CNH, DETRAN, the Brazilian Traffic Code) show the target country. The number in the link may be a per-victim tag (my reading). | Read the decoded body |

## Reputation and landing page checks

| Source | Result | How I used it |
|---|---|---|
| VirusTotal | 0 of 95 vendors flagged the host. The first report was dated Apr 15, 00:52 UTC, about 12 hours after delivery. Status 200, `text/html`, serving IP `34.143.78.2` (US). | **Not relied on.** New attacker infrastructure is often unknown at delivery time. A clean result is a snapshot, not a clearance. |
| urlscan.io | One public scan (Nov 17, 2026, 14:36 UTC, manual, scanned from France). No verdict. No screenshot. Main IP belongs to Google Cloud Platform. TLS certificate issued Nov 3, 2026. | Confirms Google-cloud hosting. No screenshot, so the page a victim saw in April **was not observed**. |
| Saved page text (urlscan DOM) | No `<form`, no `password`, no `placa`. One `cpf` match, which was a false alarm inside embedded image data (base64). 22 matches for `form`, probably inside words such as "transform" (not verified). | A text search finds letters, not meaning. The stored page shows no form, but it is a November copy and tells us little about April. |

## Verdict and reasoning
**Phishing, high confidence.** The sender address uses a "domain" with no ending, so it cannot be a real internet address, and the sender set up no SPF, DKIM, or DMARC at all. Together with a link that hides its destination behind a fake `microsoft.com` username and a first server that introduced itself as "this computer", the email was built to deceive. Several independent clues agree, so the verdict does not rest on any single check, and it does not depend on reputation results.

## Not confirmed
- **What the landing page asked for.** The only saved scan is from November, has no screenshot, and shows no form. The purpose (for example personal details or a payment for a fake fine) is a hypothesis, not a finding.
- **Whether anyone clicked, and who else received it.** This sample comes from a research collection, and no mail, DNS, or web proxy logs exist for it. In a real SOC these would be checked first.
- **Who is behind it.** The sending IP and hosting accounts are rented infrastructure.

## Indicators (defanged)

| Type | Value |
|---|---|
| Sender address | `consultardebitos@pedagiodigital474073043` |
| Reply-To | `suporte@notificacoes` |
| Sending IP | `20[.]226[.]48[.]216` |
| Link host | `pdigital6-917444234705[.]southamerica-east1[.]run[.]app` |
| Full link | `hxxps://microsoft[.]com-183401932pedagio@pdigital6-917444234705[.]southamerica-east1[.]run[.]app` |
| Subject ID / body reference | 528267521 / 183401932 |

## Recommended actions (if this were a live incident)

| Action | Reason |
|---|---|
| Block the sender and the **exact link host**. Do not block all of `run.app` or all of Microsoft's range. | Stops this campaign without breaking honest services |
| Search mail logs for the same sender, subject, or link host, and remove other copies | Finds and contains the spread |
| Search DNS and web proxy logs for the link host | Shows who clicked |
| If anyone clicked or entered details: reset their credentials and warn them | Limits the harm |
| Report the host to the cloud provider's abuse team | Gets the page taken down |
| Warn users in plain language (see below) | Teaches people to spot it |

## Detection ideas
These are hypotheses for tuning, not tested rules:
- A sender domain with no valid top-level ending.
- A first `Received` hop announcing `[127.0.0.1]` or `localhost`.
- SPF, DKIM, and DMARC all `none` together.
- A link whose text before an `@` looks like a trusted domain.
- A link host on a shared cloud-hosting domain, matched by the full hostname, not by the whole shared domain.

## User-facing guidance (example)
> This message is fake. It pretends to be a toll or traffic service and threatens fines and license points to make you click. Do not click the button, do not reply, and do not enter any details. If you are worried about a real toll or fine, go to the official service's website by typing its address yourself. Delete the message.

## Lessons learned
1. Read `Received` lines from the bottom up, and trust what the receiving server recorded, not what the sender announced.
2. Keep **observations** (exact evidence) separate from **conclusions** (what they mean).
3. In any link, find the `@` first: everything before it is decoration.
4. A clean reputation result on new infrastructure is not reliable. Build the case from the email itself.
5. A text search finds letters, not meaning: read the surrounding text before concluding.
6. Say exactly what you could not confirm.
