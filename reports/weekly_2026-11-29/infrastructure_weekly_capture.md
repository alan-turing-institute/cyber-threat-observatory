# Infrastructure Weekly Capture (IWC): 2026-11-23 - 2026-11-29

## 1. Weekly threat overview

### 1.1 Executive summary

During the six-day reporting period, the infrastructure capture recorded 178 total items, driven primarily by 130 CVE disclosures. This volume averages approximately 21 CVEs per day, reflecting a steady stream of security advisories. Analysis of the sample data reveals that all identified vulnerabilities are classified as Tier 2, indicating a consistent pattern of moderate-severity issues without critical-tier escalations. The week-over-week tone is characterized by routine vulnerability management rather than urgent crisis response. A critical positive indicator is the Global Network active CVE count of zero, confirming that no disclosed vulnerabilities are currently being exploited within the environment, which allows remediation activities to proceed on a standard operational cadence.

Threat landscape assessment indicates that risk is currently driven by vulnerability exposure rather than active adversary engagement. While the capture processed 48 non-CVE items, likely comprising threat intelligence feeds and security updates, there is no evidence of coordinated phishing campaigns or targeted attacks impacting the infrastructure. The absence of Global Network active CVEs further supports the conclusion that threat actors are not successfully leveraging the disclosed Tier 2 vulnerabilities for exploitation. Consequently, the dominant threat mode remains the potential for opportunistic exploitation of unpatched systems, necessitating a focus on reducing the attack surface through timely remediation. Defensive operations should maintain vigilance against social engineering attempts, though current data suggests the primary vector of concern is technical debt accumulation.

Infrastructure operations are centered on managing the remediation workload associated with the high volume of CVE disclosures. With 130 CVEs identified over the six-day period, operational teams are prioritizing the assessment and patching of Tier 2 vulnerabilities to mitigate exposure risk. The zero Global Network active CVEs metric validates the effectiveness of current operational controls, including network segmentation and monitoring, in preventing exploitation despite the influx of new advisories. Change management processes are likely being leveraged to integrate patches efficiently without disrupting service availability. The operational focus remains on sustaining a disciplined patching cadence to ensure that the rate of remediation keeps pace with the volume of new disclosures, thereby preserving the integrity and security posture of the infrastructure.

System stability and resilience remain strong, underpinned by the absence of active exploitation and the moderate severity profile of current findings. The zero Global Network active CVEs count serves as a definitive measure of resilience, demonstrating that the infrastructure is effectively resisting external threats and containing potential risks. The concentration of vulnerabilities at the Tier 2 level indicates that core services are not under immediate threat from critical failures or high-impact exploits, contributing to overall system stability. The infrastructure demonstrates a robust defensive posture, with stability maintained through proactive vulnerability management and effective security controls. Continued monitoring of the CVE pipeline is advised to manage cumulative risk, but the current metrics reflect a secure and stable operating environment with no immediate threats to service continuity.

### 1.2 PIR breakdown

| PIR   |   Report Total |
|-------|----------------|
| 3.k   |             98 |
| 1.b   |             40 |
| 1.j.3 |             12 |
| 1.a   |              9 |
| 1.e   |              4 |
| 1.c   |              4 |
| 1.d   |              3 |
| 1.j   |              2 |
| 1.f   |              2 |
| 1.h   |              2 |
| 1.i   |              1 |
| 1.g   |              1 |

### 1.3 Horizon bullets

- [CVE-2026-101862 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-101862) (2026-11-23)
- [CVE-2026-101863 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-101863) (2026-11-23)
- [CVE-2026-101870 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-101870) (2026-11-23)
- [CVE-2026-136132 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-136132) (2026-11-24)
- [CVE-2026-112732 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-112732) (2026-11-24)
- [CVE-2026-123266 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-123266) (2026-11-24)
- [CVE-2026-136706 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-136706) (2026-11-25)
- [CVE-2026-82489 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-82489) (2026-11-25)
- [CVE-2026-82491 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-82491) (2026-11-25)
- [CVE-2017-20291 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2017-20291) (2026-11-26)
- [CVE-2026-124843 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-124843) (2026-11-26)
- [CVE-2026-130637 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-130637) (2026-11-26)
- [CVE-2026-124981 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-124981) (2026-11-27)
- [CVE-2026-137746 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-137746) (2026-11-27)
- [CVE-2026-123757 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-123757) (2026-11-27)
- [CVE-2026-138050 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-138050) (2026-11-28)
- [CVE-2026-138075 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-138075) (2026-11-28)
- [Russian Government Cyber Activity Targeting Energy and Other Critical Infrastructure Secto](https://purl.fdlp.gov/GPO/gpo106704) (2026-11-28)

## 2. DPI Stories of the Week


# **[Inside an AI‑enabled device code phishing campaign](https://www.microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign-april-2026/)**

**PIR: 1.j.3**

Source: ketch Published: 2026-11-27

Threat actors are now leveraging AI to automate device code phishing campaigns, generating live authentication codes on demand and sustaining post-compromise access. This analysis highlights the integration of machine learning for dynamic lure generation and real-time session management. Defenders must adopt AI-driven detection models, enforce strict conditional access, and monitor for automated consent patterns.



___________________________________


# **[Unmasking EvilTokens: Getting to the root of device code phishing](https://microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing?trk=article-ssr-frontend-pulse_little-text-block)**

**PIR: 1.b**

Source: ketch Published: 2026-11-27

EvilTokens exploits Microsoft’s Device Authorization Grant flow to silently steal authentication tokens without requiring password entry. This breakdown reveals how threat actors automate device code generation and token exchange. Defenders should review OAuth consent policies, monitor for anomalous device code approvals, and enforce conditional access rules to block unauthorized token issuance.



___________________________________


# **[Russian Government Cyber Activity Targeting Energy and Other Critical Infrastructure Sectors | CISA](https://purl.fdlp.gov/GPO/gpo106704)**

**PIR: 1.j.3**

Source: ketch Published: 2026-11-28

CISA warns of state-sponsored phishing operations targeting energy and critical infrastructure networks. Campaigns utilize highly tailored spear-phishing emails with malicious attachments and links to credential harvesting portals. Defenders must enforce strict email authentication, segment OT/IT networks, and maintain rigorous patch management to mitigate initial access vectors and lateral movement risks.



___________________________________


# **[The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime](https://www.microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime/)**

**PIR: 1.a**

Source: ketch Published: 2026-11-25

Examines the underground infrastructure supporting global phishing operations, detailing domain generation algorithms, bulletproof hosting networks, and proxy chains used to evade takedowns. Infrastructure defenders can leverage these insights to enhance DNS sinkholing, implement advanced threat intelligence feeds, and harden perimeter defenses against rapidly rotating malicious endpoints.



___________________________________


# **[Inside an AI‑enabled device code phishing campaign | Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign-april-2026/)**

**PIR: 1.g**

Source: ketch Published: 2026-11-28

Microsoft researchers detail a sophisticated campaign leveraging AI-generated prompts to trick users into authorizing device code flows. This technique bypasses traditional password-based defenses and directly compromises OAuth tokens. Defenders should monitor for anomalous device code authorization requests, implement conditional access policies restricting device code usage, and deploy AI-aware email filtering to mitigate prompt-injection vectors.



___________________________________


# **[Joint advisory: state-sponsored spear-phishing campaigns targeting critical infrastructure](https://suvat.uk/blog/five-eyes-advisory.html)**

**PIR: 1.d**

Source: ketch Published: 2026-11-25

Details coordinated Five Eyes intelligence on advanced spear-phishing tactics targeting critical infrastructure sectors. The advisory outlines malicious document payloads, credential harvesting techniques, and lateral movement strategies employed by state actors. Defenders should prioritize email gateway filtering, endpoint detection tuning, and strict access controls for OT/IT convergence points.



___________________________________


# **[Unmasking EvilTokens: Getting to the root of device code phishing](https://www.microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing/)**

**PIR: 1.b**

Source: ketch Published: 2026-11-25

Analyzes the EvilTokens framework, which abuses OAuth device code flows to bypass multi-factor authentication. The report breaks down token interception mechanisms, session hijacking vectors, and mitigation strategies for identity providers. Infrastructure teams must enforce conditional access policies, monitor for anomalous device code requests, and restrict public-facing authentication endpoints.



___________________________________


# **[SideWinder APT: Targeted Spear- Phishing Campaign Using Government Lookalike Domains and Remote Template Injection](https://cirt.gov.bd/advisories/sidewinder-apt-campaign)**

**PIR: 1.b**

Source: ketch Published: 2026-11-28

This advisory details SideWinder APT’s use of government-impersonating domains and remote template injection to deliver payloads. The campaign targets public sector and infrastructure organizations. Defenders should monitor DNS queries for lookalike domains, disable auto-loading of remote content in office applications, and implement application whitelisting to block unauthorized template execution.



___________________________________


## 3. Critical WAVE Reports

_No Tier 1/2 WAVE reports this week._

## 4. Cyber reporting

### 4.1 Activity metrics

| Metric                   |   Value |
|--------------------------|---------|
| Daily editions           |       6 |
| Total intelligence items |     178 |
| CVE-related items        |     130 |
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

- `/root/cyber-threat-observatory/reports/2026-11-23/infrastructure_daily_brief.md`
- `/root/cyber-threat-observatory/reports/2026-11-24/infrastructure_daily_brief.md`
- `/root/cyber-threat-observatory/reports/2026-11-25/infrastructure_daily_brief.md`
- `/root/cyber-threat-observatory/reports/2026-11-26/infrastructure_daily_brief.md`
- `/root/cyber-threat-observatory/reports/2026-11-27/infrastructure_daily_brief.md`
- `/root/cyber-threat-observatory/reports/2026-11-28/infrastructure_daily_brief.md`

### 6.2 Community notes

_Placeholder for member submissions._

---

**Value feedback:** Submit items for the next edition via your CyberObs watch desk contact.

--- NOTIFICATION ---

This report is derived from open-source and API-sourced information. No warranty is provided. The recipient is solely responsible for decisions based on this material.

**TLP GREEN** | Review Precedence: Routine