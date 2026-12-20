# Infrastructure Weekly Capture (IWC): 2026-12-14 - 2026-12-20

## 1. Weekly threat overview

### 1.1 Executive summary

During the six-day reporting period, the infrastructure capture pipeline processed a total of 194 items, with vulnerability disclosures driving the majority of activity. Specifically, 146 CVEs were ingested, comprising approximately 75% of the total volume. The week-over-week tone is characterized by a steady, high-volume influx of vulnerability data rather than acute crisis signals. While the disclosure rate is elevated, the metric for globally active CVEs remains at zero, indicating that the current landscape is defined by publication velocity rather than active exploitation, allowing the security posture to remain stable despite the increased data load.

Threat mode analysis reveals a landscape dominated by vulnerability disclosure risks with no significant indicators of active phishing or social engineering campaigns. The captured sample consists primarily of Tier 2 vulnerabilities, reflecting a broad but moderate severity profile across multiple vendors. A single Tier 1 CVE (CVE-2022-51036) was identified on December 17, requiring prioritized assessment, but the absence of active CVEs suggests threat actors have not yet weaponized these flaws. The threat environment remains focused on potential exploitation windows, necessitating continued vigilance in patch management without the immediate pressure of active adversary campaigns.

Infrastructure operations demonstrated robust performance throughout the six-day window, maintaining consistent throughput and successfully categorizing all 194 captured items. The pipeline handled the high concentration of CVE data efficiently, with no reported bottlenecks or ingestion failures. Operational metrics indicate a healthy data flow across the reporting dates, supporting timely enrichment and risk scoring. The operations team is well-positioned to support remediation workflows, with the current volume manageable within standard processing capacities, ensuring that vulnerability intelligence is delivered to stakeholders without delay.

System stability and resilience are currently strong, underpinned by the zero count of active CVEs and the lack of active exploitation evidence. The infrastructure remains resilient against the disclosed threats, as the gap between disclosure and weaponization has not been bridged by adversaries. However, the accumulation of 146 CVEs, including one Tier 1 finding, underscores the importance of maintaining rigorous patching disciplines to preserve this resilient state. Proactive remediation of the identified vulnerabilities is essential to prevent technical debt accumulation and to ensure long-term stability as the threat landscape evolves.

### 1.2 PIR breakdown

| PIR   |   Report Total |
|-------|----------------|
| 3.k   |            129 |
| 1.b   |             22 |
| 1.a   |              6 |
| 1.c   |              5 |
| 1.e   |              4 |
| 1.g   |              3 |
| 1.b.2 |              2 |
| 1.c.3 |              2 |
| 1.a.1 |              2 |
| 1.e.1 |              2 |
| 1.d.1 |              2 |
| 1.f   |              2 |
| 1.h   |              2 |
| 1.d   |              2 |
| 1.c.1 |              1 |
| 1.f.1 |              1 |
| 1.a.3 |              1 |
| 1.c.2 |              1 |
| 1.d.2 |              1 |
| 1.b.1 |              1 |
| 1.i   |              1 |
| 1.j   |              1 |
| 1.e.2 |              1 |

### 1.3 Horizon bullets

- [CVE-2026-150223 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-150223) (2026-12-14)
- [CVE-2026-150811 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-150811) (2026-12-14)
- [CVE-2026-151147 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-151147) (2026-12-14)
- [CVE-2026-112206 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-112206) (2026-12-15)
- [CVE-2026-114461 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-114461) (2026-12-15)
- [CVE-2026-127227 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-127227) (2026-12-15)
- [CVE-2026-125644 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-125644) (2026-12-16)
- [CVE-2026-125645 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-125645) (2026-12-16)
- [CVE-2026-125648 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-125648) (2026-12-16)
- [CVE-2022-51036 (Tier 1)](https://nvd.nist.gov/vuln/detail/CVE-2022-51036) (2026-12-17)
- [CVE-2026-109489 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-109489) (2026-12-17)
- [CVE-2026-115432 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-115432) (2026-12-17)
- [CVE-2026-151236 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-151236) (2026-12-18)
- [CVE-2026-155592 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-155592) (2026-12-18)
- [CVE-2026-155593 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-155593) (2026-12-18)
- [CVE-2026-155441 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-155441) (2026-12-19)
- [CVE-2026-150191 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-150191) (2026-12-19)
- [CVE-2026-156004 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-156004) (2026-12-19)

## 2. DPI Stories of the Week


# **[Inside Tycoon2FA: How a leading AiTM phishing kit operated at scale](https://microsoft.com/en-us/security/blog/2026/03/04/inside-tycoon2fa-how-a-leading-aitm-phishing-kit-operated-at-scale)**

**PIR: 1.b**

Source: ketch Published: 2026-12-16

A deep dive into the Tycoon2FA AiTM kit reveals how reverse-proxy techniques bypass multi-factor authentication by intercepting and relaying sessions in real time. The report provides technical indicators, deployment patterns, and mitigation strategies for identity teams to detect and block AiTM attacks across enterprise environments.



___________________________________


# **[Hostile Harbor Phishing Kit Launches a Scripted Account Takeover in Seconds](http://huntress.com/blog/hostile-harbor-phishing-kit)**

**PIR: 1.a**

Source: ketch Published: 2026-12-16

Huntress researchers detail the Hostile Harbor kit, which automates account takeover by chaining credential harvesting with rapid session hijacking scripts. The post includes IOC lists, behavioral indicators for SIEM correlation, and identity governance recommendations to limit blast radius and enforce step-up authentication for sensitive actions.



___________________________________


# **[M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrations | Huntress](https://www.huntress.com/blog/device-code-phishing-m365-registrations)**

**PIR: 1.c.1**

Source: ketch Published: 2026-12-14

This Huntress analysis details a widespread campaign exploiting Microsoft 365 device code authentication flows to register rogue Entra ID applications. Attackers trick users into authorizing malicious apps, granting persistent API access without passwords. Defenders must audit Entra ID consent policies, enforce admin consent requirements, and monitor for unusual device code grant events. The article outlines detection queries for Microsoft Graph and recommends conditional access rules to mitigat



___________________________________


# **[Inside an AI‑enabled device code phishing campaign](https://microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign)**

**PIR: 1.d.1**

Source: ketch Published: 2026-12-15

Examines how threat actors use AI to craft highly convincing prompts for OAuth device code flows, bypassing traditional MFA. Details the technical mechanics of token interception and tenant registration abuse. Critical for identity architects implementing conditional access policies and monitoring for anomalous device registrations.



___________________________________


# **[Joint advisory: state-sponsored spear-phishing campaigns targeting critical infrastructure](https://suvat.uk/blog/five-eyes-advisory.html)**

**PIR: 1.i**

Source: ketch Published: 2026-12-17

A Five Eyes joint advisory warns of state-sponsored spear-phishing campaigns actively targeting energy, transport, and water sectors. The threat actors utilize highly tailored lures, compromised vendor credentials, and advanced obfuscation to infiltrate operational technology environments. Critical infrastructure operators must enforce strict email authentication, segment OT networks, and validate all third-party access requests immediately.



___________________________________


# **[Hostile Harbor Phishing Kit: Scripted Account Takeover | Huntress](https://www.huntress.com/blog/hostile-harbor-phishing-kit)**

**PIR: 1.b.2**

Source: ketch Published: 2026-12-14

Huntress researchers dissect the Hostile Harbor phishing kit, revealing automated scripts that facilitate rapid account takeover post-initial compromise. The kit leverages dynamic form generation and session hijacking techniques to bypass standard web application firewalls. Infrastructure defenders should monitor for anomalous POST requests to known kit endpoints and implement strict session validation. The report provides IOCs, network signatures, and architectural diagrams to aid in blocking k



___________________________________


# **[Unmasking EvilTokens: Getting to the root of device code phishing | Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing/)**

**PIR: 1.c.3**

Source: ketch Published: 2026-12-14

Microsoft researchers trace the root cause of device code phishing to the EvilTokens toolkit, which automates token theft and session persistence. The campaign abuses OAuth 2.0 device authorization grants to bypass MFA. The report details network indicators, malicious redirect URIs, and token validation bypasses. Infrastructure teams should implement strict OAuth scope restrictions, monitor for suspicious device code flows, and deploy token binding controls to neutralize stolen credentials.



___________________________________


# **[The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime](https://microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime)**

**PIR: 1.a.1**

Source: ketch Published: 2026-12-15

Analyzes the underground infrastructure supporting global phishing operations, detailing domain registration patterns, hosting providers, and proxy networks. Essential for defenders implementing DNS sinkholing, threat intelligence feeds, and network-level blocking strategies to disrupt attacker supply chains before credential theft occurs.



___________________________________


## 3. Critical WAVE Reports

_No Tier 1/2 WAVE reports this week._

## 4. Cyber reporting

### 4.1 Activity metrics

| Metric                   |   Value |
|--------------------------|---------|
| Daily editions           |       6 |
| Total intelligence items |     194 |
| CVE-related items        |     146 |
| GreyNoise-active CVEs    |       0 |

### 4.2 Featured exploitation

See daily `daily_exploitation_pulse.md` files in each edition folder.

### 4.3 Featured CVEs

See daily `daily_critical_cves.md` and WAVE `TIER_*_CVE-*.md` reports.

### 4.4 Campaign / phishing summary

See daily `daily_phishing_campaigns.md` files.

## 5. Infrastructure environment snapshot

### 5.1 Major outages / advisories

_Derived from daily brief items tagged policy or infrastructure_ops._

### 5.2 Supply chain signals

_Review daily Cyber news and Vulners top-50 snapshots under `raw/`._

### 5.3 Policy and standards

_Review daily Policy and standards sections._

## 6. Reporting synopsis

### 6.1 Daily briefs published this week

- `/root/cyber-threat-observatory/reports/2026-12-14/infrastructure_daily_brief.md`
- `/root/cyber-threat-observatory/reports/2026-12-15/infrastructure_daily_brief.md`
- `/root/cyber-threat-observatory/reports/2026-12-16/infrastructure_daily_brief.md`
- `/root/cyber-threat-observatory/reports/2026-12-17/infrastructure_daily_brief.md`
- `/root/cyber-threat-observatory/reports/2026-12-18/infrastructure_daily_brief.md`
- `/root/cyber-threat-observatory/reports/2026-12-19/infrastructure_daily_brief.md`

### 6.2 Community notes

_Placeholder for member submissions._

---

**Value feedback:** Submit items for the next edition via your CyberObs watch desk contact.

--- NOTIFICATION ---

This report is derived from open-source and API-sourced information. No warranty is provided. The recipient is solely responsible for decisions based on this material.

**TLP GREEN** | Review Precedence: Routine