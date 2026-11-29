# Daily phishing and identity campaigns

- **Report date:** 2026-11-28
- **Sources:** ketch OSINT (3 queries)

## Russian Government Cyber Activity Targeting Energy and Other Critical Infrastructure Sectors | CISA

**PIR:** 1.j.3

CISA warns of state-sponsored phishing operations targeting energy and critical infrastructure networks. Campaigns utilize highly tailored spear-phishing emails with malicious attachments and links to credential harvesting portals. Defenders must enforce strict email authentication, segment OT/IT networks, and maintain rigorous patch management to mitigate initial access vectors and lateral movement risks.

Source: https://purl.fdlp.gov/GPO/gpo106704

## Inside an AI‑enabled device code phishing campaign | Microsoft Security Blog

**PIR:** 1.g

Microsoft researchers detail a sophisticated campaign leveraging AI-generated prompts to trick users into authorizing device code flows. This technique bypasses traditional password-based defenses and directly compromises OAuth tokens. Defenders should monitor for anomalous device code authorization requests, implement conditional access policies restricting device code usage, and deploy AI-aware email filtering to mitigate prompt-injection vectors.

Source: https://www.microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign-april-2026/

## Unmasking EvilTokens: Getting to the root of device code phishing | Microsoft Security Blog

**PIR:** 1.e

This deep dive exposes EvilTokens, a framework automating device code phishing to harvest long-lived access tokens. Attackers exploit legitimate OAuth 2.0 flows to maintain persistent access without triggering MFA alerts. Infrastructure teams must audit token lifetimes, enforce short-lived refresh tokens, and deploy identity protection rules that flag impossible travel or unusual device code approvals across tenant environments.

Source: https://www.microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing/

## Microsoft 365 device code phishing campaign bypasses password stealing | RL Blog

**PIR:** 1.h

ReversingLabs analyzes a targeted campaign shifting from credential harvesting to direct device code authorization requests. By bypassing password theft, attackers evade traditional web proxy and DLP controls. Defenders should prioritize monitoring Azure AD sign-in logs for device code flow anomalies, restrict OAuth app permissions, and educate users on recognizing legitimate Microsoft authorization prompts versus spoofed interfaces.

Source: https://www.reversinglabs.com/blog/device-code-phishing-campaign

## Tracking BigBear 2.0 Evilginx2 Phishing Campaign | CloudSEK

**PIR:** 1.h

CloudSEK tracks BigBear 2.0’s deployment of Evilginx2, a man-in-the-middle proxy that captures session cookies and bypasses MFA. The campaign targets enterprise cloud services, enabling seamless account takeover. Infrastructure defenders should implement certificate pinning, deploy browser isolation solutions, and configure SIEM alerts for suspicious proxy traffic patterns and anomalous session token generation.

Source: https://www.cloudsek.com/blog/tracking-bigbear-2-0-evilginx2-phishing-campaign

## Device Code Phishing is an Evolution in Identity Takeover | Proofpoint US

**PIR:** 1.e

Proofpoint outlines how device code phishing has matured into a primary identity takeover vector. Attackers exploit legitimate authentication flows to obtain valid tokens, rendering traditional password resets ineffective. Security teams should implement zero-trust identity architectures, enforce strict conditional access policies, and deploy behavioral analytics to detect unauthorized token usage across cloud infrastructure.

Source: https://www.proofpoint.com/us/blog/threat-insight/device-code-phishing-evolution-identity-takeover

## SideWinder APT: Targeted Spear- Phishing Campaign Using Government Lookalike Domains and Remote Template Injection

**PIR:** 1.b

This advisory details SideWinder APT’s use of government-impersonating domains and remote template injection to deliver payloads. The campaign targets public sector and infrastructure organizations. Defenders should monitor DNS queries for lookalike domains, disable auto-loading of remote content in office applications, and implement application whitelisting to block unauthorized template execution.

Source: https://cirt.gov.bd/advisories/sidewinder-apt-campaign

## 818 Fake US Bank Sites: ICU Phishing Campaign | KELA

**PIR:** 1.a

KELA documents a massive campaign deploying 818 counterfeit banking sites to harvest credentials and financial data. While primarily targeting consumers, the infrastructure techniques pose risks to enterprise email security. Defenders should update threat intelligence feeds, block known malicious IP ranges, and enhance web filtering policies to prevent employee access to fraudulent portals.

Source: https://www.kelacyber.com/resources/research/icu-bank-phishing-report/

