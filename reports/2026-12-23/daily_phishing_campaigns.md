# Daily phishing and identity campaigns

- **Report date:** 2026-12-23
- **Sources:** ketch OSINT (3 queries)

## M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrations | Huntress

**PIR:** 1.f

Huntress documents a campaign exploiting device code flows to register hundreds of rogue Entra ID applications, granting attackers persistent access. The analysis highlights misconfigured consent policies and weak conditional access rules. Infrastructure administrators should enforce admin consent workflows, monitor for unauthorized app registrations, and implement just-in-time access for privileged identity management.

Source: https://www.huntress.com/blog/device-code-phishing-m365-registrations

## Breaking the code: Multi-stage ‘code of conduct’ phishing campaign leads to AiTM token compromise

**PIR:** 1.d

Attackers execute a multi-stage campaign using fake compliance portals to capture live authentication tokens via Adversary-in-the-Middle techniques. This bypasses MFA and password resets. IT teams must enforce token-bound policies, monitor for impossible travel and concurrent sessions, and consider certificate-based authentication to neutralize token theft.

Source: https://microsoft.com/en-us/security/blog/2026/05/04/breaking-the-code-multi-stage-code-of-conduct-phishing-campaign-leads-to-aitm-token-compromise

## Inside an AI‑enabled device code phishing campaign

**PIR:** 1.b

This campaign leverages generative AI to craft highly personalized prompts that trick users into entering device codes on malicious portals. The technique bypasses traditional URL filtering and credential harvesting defenses. Infrastructure teams should enforce conditional access policies, monitor for unusual device code validation patterns, and deploy user training focused on AI-generated social engineering.

Source: https://microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign

## Unmasking EvilTokens: Getting to the root of device code phishing

**PIR:** 1.e

Microsoft details the EvilTokens toolkit, which automates device code phishing and session hijacking by intercepting OAuth flows. The report provides deep technical insights into how the framework evades detection and maintains persistence. Defenders should audit OAuth consent grants, restrict device code usage to approved applications, and deploy behavioral analytics to flag token replay attacks.

Source: https://microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing

## Microsoft 365 device code phishing campaign bypasses password stealing | RL Blog

**PIR:** 1.h

ReversingLabs examines a campaign that circumvents traditional password-stealing mechanisms by targeting device code authentication flows. The attack chain demonstrates how threat actors maintain session validity even after password changes. IT teams should implement token lifetime restrictions, monitor for suspicious OAuth token issuance, and deploy continuous authentication monitoring to detect compromised sessions.

Source: https://www.reversinglabs.com/blog/device-code-phishing-campaign

## The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime

**PIR:** 1.a

Microsoft researchers dissect the underground infrastructure supporting global phishing operations, revealing shared hosting networks, domain generation algorithms, and proxy chains used to evade takedowns. Defenders can leverage these IOCs to harden DNS filtering, implement stricter egress controls, and monitor for anomalous certificate registrations tied to known bad actors.

Source: https://microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime

## Device Code Phishing is an Evolution in Identity Takeover | Proofpoint US

**PIR:** 1.g

Proofpoint analyzes how device code phishing has evolved from simple credential harvesting to full identity takeover, leveraging modern cloud authentication protocols. The report outlines detection strategies for SIEM and EDR platforms. Defenders should prioritize monitoring for anomalous device code validation events, restrict legacy authentication, and enforce phishing-resistant multi-factor authentication.

Source: https://www.proofpoint.com/us/blog/threat-insight/device-code-phishing-evolution-identity-takeover

## Gophish at Global Scale: Tracing a Multi-Continent Phishing Campaign

**PIR:** 1.c

Censys traces a massive deployment of the open-source Gophish framework across multiple continents, highlighting how threat actors automate credential harvesting at scale. The analysis reveals common configuration errors and infrastructure footprints. Defenders should block known Gophish default endpoints, monitor for suspicious outbound connections to phishing-as-a-service IPs, and implement email authentication hardening.

Source: https://censys.com/blog/gophish-at-global-scale-tracing-a-multi-continent-phishing-campaign

