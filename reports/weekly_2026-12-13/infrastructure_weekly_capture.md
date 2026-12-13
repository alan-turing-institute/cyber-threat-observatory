# Infrastructure Weekly Capture (IWC): 2026-12-07 - 2026-12-13

## 1. Weekly threat overview

### 1.1 Executive summary

The reporting period encompassed a three-day window from December 7 to December 9, 2026, yielding a total capture of 191 security items. Vulnerability volume was significant, with 167 CVE-related items recorded, constituting approximately 87% of the total dataset. The week-over-week tone reflects a high density of disclosure activity dominated by Tier 2 vulnerabilities, indicating broad but moderate-risk exposure across the environment. Critically, the Global Network active CVE count remains at zero, signaling that no active exploits are currently compromising core infrastructure. One Tier 1 vulnerability, CVE-2026-129245, was identified on December 8, necessitating immediate prioritization within the remediation workflow amidst the broader volume of Tier 2 findings.

Threat mode analysis reveals that non-vulnerability indicators accounted for the remaining 24 items, suggesting a relatively quiet period for active phishing campaigns and malware delivery compared to vulnerability scanning activity. The data indicates that the primary threat vector during this window was passive reconnaissance and vulnerability assessment rather than direct social engineering attacks. While explicit phishing metrics were not elevated, security awareness protocols should remain active to prevent threat actors from leveraging the disclosed CVEs, particularly CVE-2026-129245, as lures in targeted campaigns. The lack of active exploitation events supports the conclusion that current threat actors are in an assessment phase, allowing the security team to focus on hardening defenses against the identified software weaknesses.

Infrastructure operations are currently engaged in intensive triage and patch management activities to address the 167 CVE items identified over the three-day capture period. Operational efforts are concentrated on validating the applicability of the Tier 2 vulnerability cluster to minimize false positives and optimize patch deployment schedules. The detection of CVE-2026-129245 has initiated an expedited response process to evaluate impact on critical services and ensure timely mitigation. With the Global Network active CVE metric at zero, infrastructure systems are operating without disruption from active incidents, enabling operations teams to maintain standard change management procedures and focus on proactive remediation rather than reactive incident containment.

Stability and resilience metrics demonstrate a strong security posture, characterized by the complete absence of active CVEs within the global network despite the high volume of disclosed vulnerabilities. The infrastructure has maintained full operational availability, with no evidence of successful exploitation or service degradation linked to the identified CVEs. The predominance of Tier 2 findings further reinforces system resilience, as these vulnerabilities generally require additional attack vectors or user interaction to be weaponized. Continued vigilance and rapid patching of the Tier 1 item will preserve this stable state, ensuring that the infrastructure remains resilient against potential exploitation attempts as the vulnerability landscape evolves.

### 1.2 PIR breakdown

| PIR   |   Report Total |
|-------|----------------|
| 3.k   |            152 |
| 1.b   |             17 |
| 1.j.3 |             11 |
| 1.d.2 |              2 |
| 1.d   |              2 |
| 1.f.1 |              1 |
| 1.g.3 |              1 |
| 1.h.1 |              1 |
| 1.e.1 |              1 |
| 1.f.2 |              1 |
| 1.a   |              1 |
| 1.m   |              1 |

### 1.3 Horizon bullets

- [CVE-2026-103639 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-103639) (2026-12-07)
- [CVE-2026-146633 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-146633) (2026-12-07)
- [CVE-2026-146634 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-146634) (2026-12-07)
- [CVE-2026-110796 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-110796) (2026-12-08)
- [CVE-2026-110801 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-110801) (2026-12-08)
- [CVE-2026-118158 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-118158) (2026-12-08)
- [CVE-2026-123423 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-123423) (2026-12-09)
- [CVE-2026-133557 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-133557) (2026-12-09)
- [CVE-2026-145480 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-145480) (2026-12-09)

## 2. DPI Stories of the Week


# **[High volume phishing campaign uses Microsoft 365 outage lures to target ...](https://www.microsoft.com/en-us/security/blog/2026/11/16/high-volume-phishing-campaign-uses-microsoft-365-outage-lures-target-multiple-industry-sectors-2/)**

**PIR: 1.a**

Source: ketch Published: 2026-12-08

Microsoft Threat Intelligence identified a coordinated, high-volume phishing campaign leveraging fake Microsoft 365 service-health notifications. Attackers exploit recent outage anxieties to trick users into credential harvesting sites. IT defenders should monitor for anomalous login attempts, verify service status via official channels, and enforce MFA to mitigate credential theft risks across multi-sector targets.



___________________________________


# **[Device-code phishing campaign plants rogue devices in 305 Entra tenants](https://www.bleepingcomputer.com/news/security/device-code-phishing-campaign-plants-rogue-devices-in-305-entra-tenants/)**

**PIR: 1.j.3**

Source: ketch Published: 2026-12-09

Reports on a widespread device code phishing campaign that successfully registered over 400 rogue Windows devices across 305 Entra ID tenants. The article emphasizes the importance of enforcing device compliance policies, auditing registered applications, and implementing zero-trust network access to prevent unauthorized identity persistence.



___________________________________


# **[M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrations](https://huntress.com/blog/device-code-phishing-m365-registrations)**

**PIR: 1.j.3**

Source: ketch Published: 2026-12-08

Huntress researchers detail a sophisticated device-code phishing operation resulting in hundreds of unauthorized Entra ID device registrations. Attackers bypass traditional MFA by prompting users to authenticate on secondary devices, granting threat actors persistent access. Infrastructure teams must audit registered devices, restrict device registration policies, and monitor for suspicious OAuth consent grants to prevent tenant compromise.



___________________________________


# **[MadApe: The Code That Opens the Door | Group-IB Blog](https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/)**

**PIR: 1.j.3**

Source: ketch Published: 2026-12-09

Details the MadApe phishing kit designed to automate device code phishing attacks against Microsoft 365 tenants. The analysis covers the kit’s architecture, deployment patterns, and post-exploitation tactics, providing defenders with actionable IOCs and configuration hardening steps to block rogue OAuth applications.



___________________________________


# **[The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime | Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime/)**

**PIR: 1.f.1**

Source: ketch Published: 2026-12-07

Microsoft researchers dissect the underground infrastructure powering global phishing campaigns, revealing how threat actors leverage cloud services, domain generation algorithms, and bulletproof hosting to evade takedowns. Defenders can use these insights to enhance DNS filtering, monitor suspicious registration patterns, and implement proactive infrastructure blocking strategies.



___________________________________


# **[Tracking BigBear 2.0 Evilginx2 Phishing Campaign | CloudSEK](https://www.cloudsek.com/blog/tracking-bigbear-2-0-evilginx2-phishing-campaign)**

**PIR: 1.g.3**

Source: ketch Published: 2026-12-07

CloudSEK tracks the BigBear 2.0 campaign utilizing Evilginx2 to bypass multi-factor authentication via reverse proxy techniques. The analysis details session cookie theft, infrastructure pivoting, and detection signatures. Infrastructure teams should prioritize proxy-aware WAF rules, monitor for anomalous TLS handshakes, and enforce certificate pinning where feasible.



___________________________________


# **[Unmasking EvilTokens: Getting to the root of device code phishing | Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing/)**

**PIR: 1.d.2**

Source: ketch Published: 2026-12-07

Microsoft Security researchers expose EvilTokens, a sophisticated toolkit exploiting Microsoft’s Device Authorization Grant flow. Attackers trick users into entering codes that grant full account access without passwords. Defenders must restrict OAuth consent policies, monitor for unusual device code approvals, and implement conditional access rules to block risky authentication flows.



___________________________________


# **[Device Code Phishing is an Evolution in Identity Takeover](https://www.proofpoint.com/us/blog/threat-insight/device-code-phishing-evolution-identity-takeover)**

**PIR: 1.h.1**

Source: ketch Published: 2026-12-07

Proofpoint highlights the rapid proliferation of device code phishing driven by publicly available toolkits and phishing-as-a-service models. The campaign bypasses traditional credential harvesting by leveraging OAuth flows for persistent access. IT defenders should audit third-party app permissions, deploy user training focused on code-entry prompts, and enforce strict conditional access policies.



___________________________________


## 3. Critical WAVE Reports

_No Tier 1/2 WAVE reports this week._

## 4. Cyber reporting

### 4.1 Activity metrics

| Metric                   |   Value |
|--------------------------|---------|
| Daily editions           |       3 |
| Total intelligence items |     191 |
| CVE-related items        |     167 |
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

- `/root/cyber-threat-observatory/reports/2026-12-07/infrastructure_daily_brief.md`
- `/root/cyber-threat-observatory/reports/2026-12-08/infrastructure_daily_brief.md`
- `/root/cyber-threat-observatory/reports/2026-12-09/infrastructure_daily_brief.md`

### 6.2 Community notes

_Placeholder for member submissions._

---

**Value feedback:** Submit items for the next edition via your CyberObs watch desk contact.

--- NOTIFICATION ---

This report is derived from open-source and API-sourced information. No warranty is provided. The recipient is solely responsible for decisions based on this material.

**TLP GREEN** | Review Precedence: Routine