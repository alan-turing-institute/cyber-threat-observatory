# Daily phishing and identity campaigns

- **Report date:** 2026-12-20
- **Sources:** ketch OSINT (3 queries)

## M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrations | Huntress

**PIR:** 1.i

Huntress researchers detail a sophisticated device code phishing campaign resulting in hundreds of unauthorized Entra ID registrations. Attackers bypass traditional password protections by tricking users into authorizing malicious apps via device codes. Defenders must audit conditional access policies, monitor for anomalous app registrations, and educate users on device code prompts.

Source: https://www.huntress.com/blog/device-code-phishing-m365-registrations

## High volume phishing campaign uses Microsoft 365 outage lures to target ...

**PIR:** 1.d

Microsoft Threat Intelligence identified a coordinated, high-volume phishing campaign exploiting fake Microsoft 365 service outage notifications. Attackers targeted multiple industry sectors globally, using deceptive emails to harvest credentials and deploy malware. Infrastructure defenders should monitor for spoofed service health alerts and enforce MFA to mitigate credential theft risks.

Source: https://www.microsoft.com/en-us/security/blog/2026/11/16/high-volume-phishing-campaign-uses-microsoft-365-outage-lures-target-multiple-industry-sectors-2/

## Device Code Phishing is an Evolution in Identity Takeover | Proofpoint US

**PIR:** 1.j.2

Proofpoint analyzes how device code phishing has evolved into a primary vector for identity takeover. By leveraging OAuth authorization flows, threat actors circumvent MFA and gain persistent access to enterprise environments. IT infrastructure teams should implement strict app consent policies, deploy user training on authorization prompts, and monitor for suspicious token issuance.

Source: https://www.proofpoint.com/us/blog/threat-insight/device-code-phishing-evolution-identity-takeover

## Unmasking EvilTokens: Getting to the root of device code phishing | Microsoft Security Blog

**PIR:** 1.i

This Microsoft Security Blog post investigates EvilTokens, a framework central to modern device code phishing attacks. Researchers explain how threat actors abuse OAuth flows to steal long-lived access tokens, bypassing traditional security controls. Infrastructure defenders are advised to restrict app permissions, implement token lifetime limits, and monitor for anomalous authentication patterns.

Source: https://www.microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing/

## Inside an AI‑enabled device code phishing campaign | Microsoft Security Blog

**PIR:** 1.h

Microsoft Security researchers dissect an AI-driven device code phishing campaign that dynamically generates highly convincing authorization requests. The campaign exploits machine learning to tailor prompts to target organizations, increasing success rates. Defenders should deploy AI-aware email filtering, enforce app consent workflows, and monitor for automated token generation patterns.

Source: https://www.microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign-april-2026/

## Microsoft 365 device code phishing campaign bypasses password stealing | RL Blog

**PIR:** 1.d

ReversingLabs details a Microsoft 365 phishing campaign that shifts focus from password theft to device code authorization. Attackers leverage this method to bypass credential-based defenses and gain direct API access. IT teams should prioritize OAuth security, enforce strict conditional access rules, and deploy real-time monitoring for unauthorized app consent events.

Source: https://www.reversinglabs.com/blog/device-code-phishing-campaign

## Russian Government Cyber Activity Targeting Energy and Other Critical Infrastructure Sectors | CISA

**PIR:** 1.a

CISA alerts on Russian state-sponsored cyber operations targeting energy and critical infrastructure sectors. The campaign utilizes highly targeted spearphishing emails to deliver initial access malware and establish persistent footholds. Defenders should enhance email gateway filtering, monitor for lateral movement indicators, and validate third-party vendor communications.

Source: https://cisa.gov/ncas/alerts/TA18-074A

## Over 500 Organizations Hit in Years-Long Phishing Campaign

**PIR:** 1.d

SecurityWeek reports on a persistent, years-long phishing campaign compromising over 500 organizations globally. Attackers employ evolving social engineering tactics and credential harvesting sites to maintain access. Infrastructure defenders should conduct regular identity hygiene audits, enforce adaptive MFA, and implement automated threat hunting for dormant compromised accounts.

Source: https://securityweek.com/over-500-organizations-hit-in-years-long-phishing-campaign

