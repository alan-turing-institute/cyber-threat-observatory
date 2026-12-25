# Daily phishing and identity campaigns

- **Report date:** 2026-12-24
- **Sources:** ketch OSINT (3 queries)

## Breaking the code: Multi-stage ‘code of conduct’ phishing campaign leads to AiTM token compromise

**PIR:** 1.b

This multi-stage campaign exploits corporate compliance training portals to deliver Adversary-in-the-Middle phishing pages. By intercepting MFA tokens in real-time, attackers bypass traditional authentication controls. Infrastructure teams must implement token binding, deploy phishing-resistant MFA methods, and monitor for anomalous OAuth consent flows to prevent account takeover.

Source: https://microsoft.com/en-us/security/blog/2026/05/04/breaking-the-code-multi-stage-code-of-conduct-phishing-campaign-leads-to-aitm-token-compromise

## The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime

**PIR:** 1.a

This report dissects the underground infrastructure supporting large-scale phishing operations, revealing how threat actors leverage bulletproof hosting, domain generation algorithms, and proxy networks to evade takedowns. IT defenders can use these insights to enhance DNS sinkholing, improve threat intelligence feeds, and strengthen perimeter monitoring against rapidly rotating phishing domains.

Source: https://microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime

## Unmasking EvilTokens: Getting to the root of device code phishing

**PIR:** 1.c

EvilTokens represents a sophisticated evolution in device code phishing, leveraging automated token exchange and session hijacking techniques. The report details the malware’s architecture, communication channels, and evasion tactics. Defenders should focus on endpoint detection rules, network traffic analysis for OAuth endpoints, and restricting device code grant flows where possible.

Source: https://microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing

## Inside an AI‑enabled device code phishing campaign

**PIR:** 1.d

Attackers are now deploying generative AI to craft highly personalized device code phishing prompts that bypass traditional email filters. This campaign demonstrates how AI dynamically adjusts language and branding to match target organizations, increasing click-through rates. Defenders should prioritize behavioral analytics, user training on OAuth consent prompts, and conditional access policies to mitigate token theft.

Source: https://microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign

## Access granted: phishing with device code authorization for account takeover

**PIR:** 1.b

This analysis explores how threat actors abuse device code authorization flows to bypass MFA and achieve persistent account access. By mimicking legitimate Microsoft 365 and Azure portals, attackers trick users into entering verification codes. Defenders must enforce phishing-resistant authentication, monitor for suspicious device code grants, and implement zero-trust identity architectures.

Source: https://proofpoint.com/us/blog/threat-insight/access-granted-phishing-device-code-authorization-account-takeover

## Storm-2372 conducts device code phishing campaign

**PIR:** 1.c

APT group Storm-2372 has shifted tactics to target enterprise identity systems via device code phishing, exploiting legitimate OAuth flows to harvest valid access tokens. The campaign emphasizes the need for continuous identity monitoring, anomaly detection in authentication logs, and strict conditional access policies to neutralize state-sponsored credential theft attempts.

Source: https://microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign

## GhostCode: Dissecting a Novel Device Code Phishing Kit

**PIR:** 1.c

GhostCode introduces a modular phishing kit designed specifically for device code authorization attacks, featuring automated victim tracking and dynamic landing page generation. Security teams can use the provided IOCs to update WAF rules, enhance email gateway filtering, and educate users on recognizing fake device code prompts in corporate environments.

Source: https://esentire.com/blog/ghostcode-dissecting-a-novel-device-code-phishing-kit

## Gophish at Global Scale: Tracing a Multi-Continent Phishing Campaign

**PIR:** 1.e

Researchers mapped a sprawling Gophish deployment spanning multiple continents, exposing how open-source phishing frameworks are weaponized for enterprise targeting. The analysis highlights infrastructure patterns, certificate usage, and hosting providers commonly abused by threat actors. Network defenders can leverage these indicators to block malicious C2 traffic, harden web proxies, and detect unauthorized phishing kit deployments.

Source: https://censys.com/blog/gophish-at-global-scale-tracing-a-multi-continent-phishing-campaign

