# Daily phishing and identity campaigns

- **Report date:** 2026-12-29
- **Sources:** ketch OSINT (3 queries)

## Unmasking EvilTokens: Getting to the root of device code phishing | Microsoft Security Blog

**PIR:** 1.g

Microsoft researchers expose EvilTokens, a sophisticated kit exploiting OAuth device code flows to steal valid access tokens without triggering traditional MFA alerts. The breakdown covers token exchange mechanisms, consent phishing pages, and detection strategies. Defenders should monitor for anomalous device code authorizations and restrict public client app registrations in Entra ID.

Source: https://www.microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing/

## The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime | Microsoft Security Blog

**PIR:** 1.h

This report dissects the rapidly evolving infrastructure behind modern phishing campaigns, highlighting how threat actors leverage cloud services, domain generation algorithms, and proxy networks to evade detection. IT defenders can use these insights to enhance DNS filtering, monitor suspicious domain registration patterns, and harden email gateway rules against infrastructure-based evasion tactics.

Source: https://www.microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime/

## M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrations

**PIR:** 1.g

Huntress documents a targeted campaign exploiting M365 device code flows to register rogue applications in Entra ID, granting attackers persistent access. The report highlights misconfigured consent policies and detection gaps. IT infrastructure teams should audit app registration permissions, enforce admin consent workflows, and deploy automated response playbooks for suspicious OAuth activity.

Source: https://huntress.com/blog/device-code-phishing-m365-registrations?hnt=z77taakcinhb

## Inside Tycoon2FA: How a leading AiTM phishing kit operated at scale | Microsoft Security Blog

**PIR:** 1.f

This deep dive examines Tycoon2FA, a commercial AiTM kit designed to intercept and relay MFA challenges in real-time. The report outlines its modular architecture, victim tracking dashboard, and evasion of conditional access policies. Identity defenders should prioritize phishing-resistant MFA, monitor for impossible travel patterns, and deploy session validation controls.

Source: https://www.microsoft.com/en-us/security/blog/2026/03/04/inside-tycoon2fa-how-a-leading-aitm-phishing-kit-operated-at-scale/

## Tracking BigBear 2.0 Evilginx2 Phishing Campaign | CloudSEK

**PIR:** 1.f

CloudSEK analyzes the BigBear 2.0 campaign utilizing the Evilginx2 proxy tool to bypass multi-factor authentication. The article details proxy configurations, certificate pinning evasion, and session hijacking techniques. Infrastructure teams should review reverse proxy logs, enforce certificate transparency monitoring, and deploy browser isolation to mitigate AiTM attacks.

Source: https://www.cloudsek.com/blog/tracking-bigbear-2-0-evilginx2-phishing-campaign

## Inside an AI‑enabled device code phishing campaign

**PIR:** 1.g

Researchers detail a campaign combining generative AI with device code phishing to craft highly convincing, context-aware lures. The AI dynamically adjusts landing pages and token exchange prompts based on victim behavior. Infrastructure teams must enhance AI-generated content detection, monitor for rapid domain turnover, and enforce strict OAuth consent policies to block automated token theft.

Source: https://microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign

## Access granted: phishing with device code authorization for account takeover

**PIR:** 1.g

Proofpoint analyzes how attackers abuse device code authorization flows to bypass traditional email security controls and achieve full account takeover. The article provides technical breakdowns of the OAuth abuse chain and detection signatures. Defenders should implement continuous authentication, monitor for unusual consent grants, and educate users on recognizing device code prompts.

Source: https://proofpoint.com/us/blog/threat-insight/access-granted-phishing-device-code-authorization-account-takeover

## Gophish at Global Scale: Tracing a Multi-Continent Phishing Campaign - Censys

**PIR:** 1.a

Censys maps a widespread Gophish deployment spanning multiple continents, revealing how attackers automate credential harvesting at scale. The analysis tracks server fingerprints, campaign URLs, and victim targeting patterns. Network security teams can leverage these IOCs to update threat intelligence feeds, block known Gophish infrastructure, and implement advanced URL reputation filtering.

Source: https://censys.com/blog/gophish-at-global-scale-tracing-a-multi-continent-phishing-campaign/

