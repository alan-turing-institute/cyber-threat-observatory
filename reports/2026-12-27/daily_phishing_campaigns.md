# Daily phishing and identity campaigns

- **Report date:** 2026-12-27
- **Sources:** ketch OSINT (3 queries)

## Unmasking EvilTokens: Getting to the root of device code phishing | Microsoft Security Blog

**PIR:** 1.g

This deep dive exposes EvilTokens, a sophisticated framework automating device code phishing at scale. The toolchain exploits OAuth flows to harvest long-lived access tokens, enabling persistent infrastructure access. Defenders should monitor for anomalous token issuance, restrict app consent permissions, and deploy identity threat detection platforms capable of flagging EvilToken-associated indicators of compromise.

Source: https://www.microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing/

## M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrations | Huntress

**PIR:** 1.g

Huntress researchers uncovered a widespread campaign leveraging device code phishing to register hundreds of rogue applications in Entra ID. Attackers trick users into authorizing malicious apps, granting persistent access without passwords. IT teams should audit Entra ID app registrations, restrict consent policies to admin-only, and monitor for unauthorized OAuth tokens to prevent long-term infrastructure compromise.

Source: https://www.huntress.com/blog/device-code-phishing-m365-registrations

## Device Code Phishing is an Evolution in Identity Takeover | Proofpoint US

**PIR:** 1.g

This analysis details how device code phishing has matured into a primary vector for identity takeover. Attackers bypass traditional password theft by prompting users to authenticate via Microsoft’s device code flow, effectively circumventing MFA. Defenders must implement conditional access policies, monitor for anomalous device code registrations, and deploy detection rules targeting suspicious OAuth consent grants.

Source: https://www.proofpoint.com/us/blog/threat-insight/device-code-phishing-evolution-identity-takeover

## Inside an AI‑enabled device code phishing campaign | Microsoft Security Blog

**PIR:** 1.h

Microsoft Threat Intelligence reveals how attackers are integrating AI to automate and personalize device code phishing campaigns. AI-generated lures increase click-through rates and adapt to security controls in real time. Defenders should prioritize behavioral analytics, deploy AI-aware email filtering, and enforce strict conditional access rules to detect and block automated identity theft attempts.

Source: https://www.microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign-april-2026/

## Microsoft 365 device code phishing campaign bypasses password stealing | RL Blog

**PIR:** 1.g

ReversingLabs documents a campaign that explicitly abandons password harvesting in favor of device code exploitation. By redirecting users to legitimate Microsoft login portals, attackers capture valid authentication tokens. Infrastructure teams must shift focus from password-centric defenses to token monitoring, implement zero-trust access controls, and educate users on recognizing device code prompts.

Source: https://www.reversinglabs.com/blog/device-code-phishing-campaign

## High volume phishing campaign uses Microsoft 365 outage lures to target ...

**PIR:** 1.a

Threat actors launched a coordinated campaign impersonating Microsoft 365 service-health notifications. By exploiting outage anxieties, attackers tricked recipients across multiple sectors into surrendering credentials. Infrastructure defenders should monitor for spoofed service status emails, enforce strict email authentication, and educate users on verifying alerts through official channels rather than clicking embedded links.

Source: https://www.microsoft.com/en-us/security/blog/2026/11/16/high-volume-phishing-campaign-uses-microsoft-365-outage-lures-target-multiple-industry-sectors-2/

