# Threat Hunt Console

A browser-based threat hunting simulator. Pick a case, read the briefing, and use a Splunk-style query language to reconstruct an attack from simulated security telemetry.

**▶ Live demo:** https://dakotaj17.github.io/threat-hunt-console/

![landing page](docs/landing.png)

## Cases

| Case | Level | Scenario | What it teaches |
|---|---|---|---|
| **First Shift** | Tutorial | A coffee shop laptop runs a fake invoice viewer | How to use the console: filtering, `stats`, wildcards, pivoting, sorting, pinning evidence (hints are free) |
| **Push Fatigue** | Beginner | Microsoft 365 account takeover at a title company ends in wire fraud | Entra ID sign-in logs, password spray vs. brute force, MFA fatigue, malicious inbox rules, BEC, rogue MFA device registration |
| **Two Weeks' Notice** | Beginner | An engineer resigns, then takes design files home that evening | Insider threat with no malware: off-hours access, baselines, USB, personal cloud and email exfiltration |
| **Overdue Invoice** | Intermediate | Phishing macro at a trucking company leads to data theft | Process trees, decoding PowerShell `-enc`, C2 beaconing, LSASS dumping, PsExec lateral movement, exfil vs. benign uploads |
| **Hot Box** | Intermediate | Linux cloud servers start mining crypto overnight | sshd logs, brute force vs. noise, curl \| bash droppers, miners disguised as kernel threads, cron and authorized_keys persistence |
| **Lights Out** | Advanced | Overnight ransomware at a plastics plant via the supplier portal | IIS log analysis, webshells, AnyDesk, credentials in `web.config`, RDP, renamed rclone exfil, shadow copy deletion, encryption timeline |
| **Key Leak** | Advanced | An AWS key pushed to a public GitHub repo | CloudTrail, attacker recon calls, backdoor IAM users, attempts to disable logging, S3 theft, crypto instances in unused regions |

Each case is mapped to MITRE ATT&CK, includes red herrings, and ends with an attack-chain report and recommended response.

![screenshot](docs/screenshot.png)

### Push Fatigue: attack chain

| Stage | Technique |
|---|---|
| Password spray over legacy auth | T1110.003 |
| MFA push bombing | T1621 |
| Inbox rule hides wire/escrow mail in RSS Feeds | T1564.008 |
| Forwarding rule to an external address | T1114.003 |
| Attacker registers their own authenticator | T1098.005 |
| Fake "updated" wiring instructions sent, then deleted | T1656 · T1070.008 |

### Overdue Invoice: attack chain

| Stage | Technique |
|---|---|
| Typosquatted vendor invoice with a macro document | T1566.001 |
| Office spawning encoded PowerShell | T1204.002, T1059.001 |
| C2 beaconing with jitter | T1071.001 |
| Scheduled task persistence | T1053.005 |
| Domain discovery | T1087, T1482, T1135 |
| LSASS dump via `comsvcs.dll` MiniDump | T1003.001 |
| PsExec lateral movement with a service account | T1021.002 |
| Archive staging with 7-Zip | T1560.001 |
| Exfiltration over the C2 channel | T1041 |
| Security log clearing | T1070.001 |

### Lights Out: attack chain

| Stage | Technique |
|---|---|
| Directory brute force with ffuf | T1595.003 |
| Webshell uploaded through an unrestricted W-9 form | T1190, T1505.003 |
| AnyDesk installed for remote desktop | T1219 |
| Service account password read from `web.config` | T1552.001 |
| RDP from the web server into internal servers | T1021.001 |
| rclone (renamed) copies shares to MEGA | T1567.002 |
| Defender disabled, shadow copies and backup catalog deleted | T1562.001, T1490 |
| Files encrypted, SQL server first | T1486 |

## Detection challenges

Closing a case unlocks three detection-writing challenges. You write a query that would alert on the attack, and it's graded against every event in the case: it has to catch all of the attacker's activity with no false alarms on normal activity. Aggregate rules work too. `... | stats dc(user) by src_ip | search dc(user)>=10` flags every event from the IPs it returns, the way a SIEM alert would.

Rules that only work because they name an indicator the attacker controls (an IP, domain, file name or account) still pass, but for half points. That's the Pyramid of Pain: detect what attackers do, not what they used.

## Features

- **14 log sources** across the cases: email, Windows auth, EDR process, DNS, network, Entra ID sign-ins, M365 audit, IIS web, file activity, Linux sshd, AWS CloudTrail, GitHub audit, USB and web proxy
- **58 investigation objectives plus 18 detection challenges** across 7 cases with scoring, optional hints, and an end-of-case report
- **Query engine:** field matching, wildcards, comparisons, `NOT`/`OR`, and pipe commands (`stats`, `top`, `rare`, `sort`, `head`, `table`, `dedup`, `search`)
- **Analyst tools:** click to pivot on any field, ±2-minute context view, query autocomplete (fields, real values from the logs, and pipe commands), and a Base64/UTF-16LE decoder
- **Incident report:** a write-up editor with a checklist of the key facts each case's report should cover, combined with your pinned evidence timeline, findings and detections, and exported as Markdown
- **Completion certificates:** after closing a case, download a PNG record with your name, score, detections, report status, skills and MITRE techniques. It's labeled as a self-reported training exercise, since progress lives in the browser
- **Light and dark themes** with a toggle on every page
- Progress is saved per case and shown on the landing page
- **Analyst profile:** an avatar drawn in SVG that ranks up from Trainee to Threat Hunter as you earn points across cases. Badges (no-hint solves, pinning evidence, finishing each case) unlock gear on the character, and you can customize the look

## Example queries

```
source=process parent=WINWORD.EXE
source=network | stats count, sum(bytes_out) by host, dest_ip | sort -sum(bytes_out)
source=auth logon_type=3 user=svc_* | table time host user src_ip
source=dns | rare query
```

## Run it locally

There's nothing to install. Clone the repo and open `index.html` in a browser.

## Design

Night-shift ops theme: midnight navy with amber for progress and actions, and cyan for information. Headings and HUD elements use Tektur, reading text uses Instrument Sans, and logs use JetBrains Mono. All three are self-hosted under the SIL Open Font License (see `fonts/`). The avatar and room are hand-drawn SVG generated in `js/profile.js`.

## Tech

Plain HTML, CSS and JavaScript, with no frameworks, build step or backend. Each dataset is generated in the browser by a seeded PRNG when you open the case, so every visitor gets the same logs. Progress is saved in `localStorage`.

```
index.html             # landing page / case picker
console.html           # the hunting console (console.html?case=<slug>)
css/style.css
js/core.js             # seeded RNG, answer hashing, case registry
js/query.js            # query language parser and pipe commands
js/app.js              # console UI
js/landing.js          # case cards + saved progress
js/profile.js          # ranks, badges, gear and the avatar SVG
js/detect.js           # grades detection rules against a case's events
js/cases/tutorial.js   # First Shift (tutorial)
js/cases/driftridge.js # Push Fatigue
js/cases/corvid.js     # Two Weeks' Notice
js/cases/lattice.js    # Hot Box
js/cases/quillstone.js # Key Leak
js/cases/halcyon.js    # Overdue Invoice
js/cases/emberridge.js   # Lights Out
```

Adding a case means adding one file to `js/cases/` that calls `HUNT.registerCase({...})` with its metadata, questions, and a `build()` function that generates the logs. Then add a `<script>` tag for it to both HTML pages.

All companies, people, domains and IPs are fictional. Attacker and external addresses use the reserved documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).

---
Built by Dakota Jackson · B.S. Cybersecurity, CompTIA Security+
