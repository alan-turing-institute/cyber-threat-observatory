# Daily phishing and identity campaigns

- **Report date:** 2026-11-30
- **Sources:** ketch OSINT (3 queries)

## Unmasking EvilTokens: Getting to the root of device code phishing

**PIR:** 1.h

EvilTokens exploits OAuth device code flows to bypass traditional MFA and credential harvesting defenses. The article outlines the attack lifecycle, technical indicators, and mitigation strategies for identity administrators. Defenders should review conditional access policies, monitor for anomalous device code authorizations, and deploy token-bound authentication to neutralize this evolving identity threat.

Source: https://microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing?trk=article-ssr-frontend-pulse_little-text-block

## Breaking the code: Multi-stage ‘code of conduct’ phishing campaign leads to AiTM token compromise

**PIR:** 1.g

This analysis reveals a sophisticated multi-stage campaign using fake compliance portals to deploy Adversary-in-the-Middle proxies. Attackers capture live session tokens in real-time, rendering passwordless and MFA controls ineffective. Infrastructure teams are advised to enforce certificate-bound tokens, restrict legacy authentication, and implement behavioral analytics to detect proxy-mediated session hijacking.

Source: https://microsoft.com/en-us/security/blog/2026/05/04/breaking-the-code-multi-stage-code-of-conduct-phishing-campaign-leads-to-aitm-token-compromise

## Inside Tycoon2FA: How a leading AiTM phishing kit operated at scale

**PIR:** 1.g

Tycoon2FA is a commercial AiTM phishing framework designed to automate MFA bypass at enterprise scale. The breakdown covers its architecture, proxy routing mechanisms, and victim targeting tactics. Security operations centers can leverage the provided IOCs and architectural insights to update WAF signatures, enhance reverse proxy detection, and harden identity providers against real-time token interception.

Source: https://microsoft.com/en-us/security/blog/2026/03/04/inside-tycoon2fa-how-a-leading-aitm-phishing-kit-operated-at-scale

## The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime

**PIR:** 1.i

This report dissects the underground infrastructure supporting large-scale phishing operations, detailing how threat actors leverage bulletproof hosting, domain generation algorithms, and proxy networks to evade takedowns. IT defenders can use these insights to enhance DNS filtering, implement proactive domain reputation monitoring, and strengthen email gateway rules against rapidly rotating phishing infrastructure.

Source: https://microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime

## Inside an AI‑enabled device code phishing campaign | Microsoft Security Blog

**PIR:** 1.e

This campaign combines generative AI with device code phishing to create highly convincing, dynamically generated login portals. AI automates content localization and real-time victim interaction, increasing success rates. Defenders must deploy AI-aware email filtering, monitor for anomalous OAuth consent requests, and enforce strict conditional access rules to counter these adaptive, machine-driven identity attacks.

Source: https://www.microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign-april-2026/

## Device Code Phishing is an Evolution in Identity Takeover | Proofpoint US

**PIR:** 1.h

Proofpoint examines how device code phishing has matured into a primary vector for enterprise identity takeover. The report details attacker methodologies, including QR code manipulation and mobile app abuse, alongside defensive recommendations. IT infrastructure teams should prioritize OAuth scope restrictions, implement device compliance checks, and educate users on verifying authorization prompts to mitigate this threat.

Source: https://www.proofpoint.com/us/blog/threat-insight/device-code-phishing-evolution-identity-takeover

## Microsoft 365 device code phishing campaign bypasses password stealing | RL Blog

**PIR:** 1.h

ReversingLabs analyzes a targeted campaign exploiting Microsoft 365 device code flows to circumvent traditional credential theft. The technical breakdown highlights how attackers leverage legitimate OAuth endpoints to obtain valid access tokens. Infrastructure defenders should audit M365 consent policies, disable unnecessary device code grants, and implement token lifecycle monitoring to prevent unauthorized session establishment.

Source: https://www.reversinglabs.com/blog/device-code-phishing-campaign

## Access granted: phishing with device code authorization for account takeover | Proofpoint US

**PIR:** 1.h

This report details how threat actors abuse device code authorization flows to achieve persistent account takeover without stealing passwords. It covers campaign infrastructure, social engineering tactics, and detection methodologies. IT teams are urged to review OAuth application permissions, enforce multi-factor authentication on consent prompts, and deploy identity threat detection tools to flag suspicious authorization patterns.

Source: https://www.proofpoint.com/us/blog/threat-insight/access-granted-phishing-device-code-authorization-account-takeover

