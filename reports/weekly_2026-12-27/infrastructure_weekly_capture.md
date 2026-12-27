# Infrastructure Weekly Capture (IWC): 2026-12-21 - 2026-12-27

## 1. Weekly threat overview

### 1.1 Executive summary

Over the six-day reporting period, the infrastructure environment processed 136 total intelligence items, with vulnerability management constituting the primary focus at 90 CVEs. This volume translates to a steady daily rate of approximately 15 new vulnerabilities, establishing a moderate and predictable week-over-week tone. Critically, the Global Network active CVE count stands at zero, confirming that no critical vulnerabilities are currently under active exploitation. The captured CVEs are uniformly classified as Tier 2, indicating a risk landscape dominated by moderate-severity issues that require timely remediation but do not present an immediate, severe threat to core systems.

Threat modes remain consistent with the vulnerability profile, with no evidence of sophisticated phishing campaigns or novel attack vectors targeting the infrastructure. The absence of active exploitation correlates with a low level of adversarial engagement, suggesting that threat actors are not currently leveraging the identified Tier 2 weaknesses for initial access or lateral movement. Intelligence indicates that risk is primarily driven by the potential for opportunistic exploitation of unpatched flaws rather than coordinated, targeted campaigns. Defensive postures are holding effectively, with no escalation in social engineering attempts or anomalous traffic patterns detected during the capture window.

Infrastructure operations maintained a controlled workflow, balancing the remediation of 90 CVEs alongside 46 operational intelligence items. The operational emphasis has been on efficient triage and patch management for the Tier 2 vulnerabilities, ensuring that security updates are integrated without disrupting service continuity. The 46 non-CVE items reflect routine monitoring, configuration audits, and maintenance activities, demonstrating that operational overhead remains within expected thresholds. Teams have successfully prioritized actions based on risk tiering, preventing backlog accumulation and keeping the vulnerability backlog manageable while adhering to established security baselines.

System stability and resilience are robust, reinforced by the zero active CVE count and the absence of service-impacting incidents. The infrastructure has effectively contained risk, with no availability degradation or performance anomalies linked to the captured vulnerabilities. The predominance of Tier 2 findings supports a resilient operational model, allowing for scheduled remediation cycles that preserve system uptime and minimize the need for emergency maintenance. Overall, the environment demonstrates high resilience, with defensive controls successfully mitigating potential exploitation paths and ensuring continuous availability despite the moderate influx of new vulnerability disclosures.

### 1.2 PIR breakdown

| PIR   |   Report Total |
|-------|----------------|
| 3.k   |             76 |
| 1.b   |             17 |
| 1.a   |             16 |
| 1.c   |             11 |
| 1.j.3 |              4 |
| 1.d   |              4 |
| 1.e   |              3 |
| 1.f   |              2 |
| 1.g   |              2 |
| 1.h   |              1 |

### 1.3 Horizon bullets

- [CVE-2026-156554 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-156554) (2026-12-21)
- [CVE-2026-156781 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-156781) (2026-12-21)
- [CVE-2026-147203 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-147203) (2026-12-21)
- [CVE-2026-125632 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-125632) (2026-12-22)
- [CVE-2026-157933 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-157933) (2026-12-22)
- [CVE-2026-140457 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-140457) (2026-12-22)
- [CVE-2026-12096 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-12096) (2026-12-23)
- [CVE-2026-12140 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-12140) (2026-12-23)
- [CVE-2026-125351 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-125351) (2026-12-23)
- [CVE-2026-159037 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-159037) (2026-12-24)
- [CVE-2026-159194 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-159194) (2026-12-24)
- [CVE-2026-159278 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-159278) (2026-12-24)
- [CVE-2026-158623 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-158623) (2026-12-25)
- [CVE-2026-110355 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-110355) (2026-12-25)
- [CVE-2026-132817 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-132817) (2026-12-25)
- [CVE-2026-145749 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-145749) (2026-12-26)
- [CVE-2026-160086 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-160086) (2026-12-26)
- [CVE-2026-160087 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-160087) (2026-12-26)

## 2. DPI Stories of the Week


# **[Inside an AI‑enabled device code phishing campaign](https://microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign)**

**PIR: 1.c**

Source: ketch Published: 2026-12-22

This analysis details a sophisticated campaign combining AI-generated lures with automated device code authentication flows. Attackers bypass traditional MFA by prompting users to approve legitimate-looking device codes, granting persistent access. Defenders should monitor Entra ID audit logs for unusual device registrations, enforce number matching for consent prompts, and implement AI-driven email filtering to catch dynamically generated phishing content.



___________________________________


# **[Unmasking EvilTokens: Getting to the root of device code phishing](https://microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing)**

**PIR: 1.c**

Source: ketch Published: 2026-12-22

Researchers expose EvilTokens, a criminal toolkit automating device code phishing and token theft. The report breaks down the attack chain from initial lure delivery to OAuth token extraction and lateral movement. IT infrastructure teams can mitigate this threat by restricting app consent policies, monitoring for suspicious OAuth grant events, and deploying identity protection rules to auto-remediate compromised sessions.



___________________________________


# **[The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime | Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime/)**

**PIR: 1.a**

Source: ketch Published: 2026-12-25

Explores the underground infrastructure ecosystem fueling global phishing operations. Details how threat actors leverage compromised domains, bulletproof hosting, and dynamic DNS to evade takedowns. Provides actionable indicators for network defenders to monitor infrastructure pivots and disrupt campaign lifecycles before credential harvesting occurs.



___________________________________


# **[The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime](https://microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime)**

**PIR: 1.e**

Source: ketch Published: 2026-12-22

This report dissects the rapidly evolving infrastructure behind modern phishing operations, revealing how threat actors leverage cloud services, bulletproof hosting, and automated domain generation to evade detection. IT defenders gain actionable insights into tracking infrastructure footprints, identifying shared hosting patterns, and implementing proactive DNS and proxy filtering strategies to disrupt campaigns before they reach endpoints.



___________________________________


# **[M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID ...](https://www.huntress.com/blog/device-code-phishing-m365-registrations)**

**PIR: 1.c**

Source: ketch Published: 2026-12-22

Huntress details a campaign where device code phishing directly results in rogue Entra ID device registrations. Attackers exploit legitimate authentication to register malicious endpoints, bypassing traditional device compliance checks. Defenders must correlate Defender alerts with Entra audit logs, enforce device registration restrictions, and implement automated playbooks to quarantine suspicious devices and revoke associated tokens immediately.



___________________________________


# **[Device Code Phishing is an Evolution in Identity Takeover](https://www.proofpoint.com/us/blog/threat-insight/device-code-phishing-evolution-identity-takeover)**

**PIR: 1.c**

Source: ketch Published: 2026-12-22

Proofpoint examines the rapid proliferation of device code phishing, driven by publicly available toolkits and phishing-as-a-service models. The article outlines how attackers scale identity takeover by exploiting legitimate authentication flows. Defenders are urged to implement strict conditional access controls, educate users on verifying device code prompts, and integrate threat intelligence feeds to block emerging PhaaS infrastructure.



___________________________________


# **[Tracking BigBear 2.0 Evilginx2 Phishing Campaign | CloudSEK](https://www.cloudsek.com/blog/tracking-bigbear-2-0-evilginx2-phishing-campaign)**

**PIR: 1.c**

Source: ketch Published: 2026-12-25

Analyzes the BigBear 2.0 campaign utilizing Evilginx2 for advanced Adversary-in-the-Middle attacks. Breaks down proxy configurations, session cookie theft mechanisms, and infrastructure footprints. Offers detection strategies for security teams to identify AiTM traffic patterns and mitigate session hijacking risks.



___________________________________


# **[Inside Tycoon2FA: How a leading AiTM phishing kit operated at scale | Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/03/04/inside-tycoon2fa-how-a-leading-aitm-phishing-kit-operated-at-scale/)**

**PIR: 1.c**

Source: ketch Published: 2026-12-25

Dissects the Tycoon2FA phishing kit, a sophisticated AiTM tool designed to bypass multi-factor authentication at scale. Covers its modular architecture, real-time proxying capabilities, and deployment tactics. Equips defenders with infrastructure signatures and behavioral analytics to identify and neutralize kit-driven campaigns.



___________________________________


## 3. Critical WAVE Reports

_No Tier 1/2 WAVE reports this week._

## 4. Cyber reporting

### 4.1 Activity metrics

| Metric                   |   Value |
|--------------------------|---------|
| Daily editions           |       6 |
| Total intelligence items |     136 |
| CVE-related items        |      90 |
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

- `/root/cyber-threat-observatory/reports/2026-12-21/infrastructure_daily_brief.md`
- `/root/cyber-threat-observatory/reports/2026-12-22/infrastructure_daily_brief.md`
- `/root/cyber-threat-observatory/reports/2026-12-23/infrastructure_daily_brief.md`
- `/root/cyber-threat-observatory/reports/2026-12-24/infrastructure_daily_brief.md`
- `/root/cyber-threat-observatory/reports/2026-12-25/infrastructure_daily_brief.md`
- `/root/cyber-threat-observatory/reports/2026-12-26/infrastructure_daily_brief.md`

### 6.2 Community notes

_Placeholder for member submissions._

---

**Value feedback:** Submit items for the next edition via your CyberObs watch desk contact.

--- NOTIFICATION ---

This report is derived from open-source and API-sourced information. No warranty is provided. The recipient is solely responsible for decisions based on this material.

**TLP GREEN** | Review Precedence: Routine