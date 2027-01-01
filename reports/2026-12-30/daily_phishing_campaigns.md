# Daily phishing and identity campaigns

- **Report date:** 2026-12-30
- **Sources:** ketch OSINT (3 queries)

## The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime

**PIR:** 1.h

Analysis of the underground infrastructure supporting large-scale phishing operations, detailing domain registration patterns, hosting providers, and proxy networks. Provides actionable indicators for network defenders to block malicious infrastructure at the DNS and proxy layers.

Source: https://microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime

## Trusted Until the Last Click: The Live Proxy Behind a Fake AI Invite

**PIR:** 1.g

Examines an adversary-in-the-middle campaign using live proxy technology to intercept MFA tokens during fake AI meeting invites. Offers infrastructure defenders guidance on identifying proxy traffic patterns, blocking malicious domains, and deploying certificate pinning to mitigate session hijacking.

Source: https://infoblox.com/blog/threat-intelligence/2026/12/trusted-until-the-last-click-the-live-proxy-behind-a-fake-ai-invite

## Inside Tycoon2FA: How a leading AiTM phishing kit operated at scale

**PIR:** 1.g

Deep dive into the Tycoon2FA adversary-in-the-middle kit, revealing its architecture, token interception methods, and deployment tactics. Provides identity and network defenders with IOCs, proxy detection signatures, and architectural recommendations to neutralize MFA-bypass campaigns.

Source: https://microsoft.com/en-us/security/blog/2026/03/04/inside-tycoon2fa-how-a-leading-aitm-phishing-kit-operated-at-scale

## Joint advisory: state-sponsored spear-phishing campaigns targeting ...

**PIR:** 1.i

Five Eyes joint advisory warning critical infrastructure operators of state-sponsored spear-phishing targeting energy, transport, and water sectors. Provides threat actor attribution, infrastructure indicators, and defensive guidance for network and identity teams to secure high-value assets.

Source: https://suvat.uk/blog/five-eyes-advisory.html

## Inside an AI‑enabled device code phishing campaign

**PIR:** 1.f

Breakdown of a campaign leveraging AI-generated lures to bypass MFA via OAuth device code flows. Highlights detection strategies for identity defenders, including monitoring for anomalous consent grants and implementing conditional access policies to restrict device code authentication.

Source: https://microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign

## Storm-2372 conducts device code phishing campaign

**PIR:** 1.i

Analysis of a state-sponsored campaign exploiting OAuth device code flows to compromise enterprise accounts. Highlights threat actor TTPs, infrastructure footprints, and defensive measures for identity teams, including enhanced monitoring of consent grants and restricting device code usage.

Source: https://microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign

## M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrations

**PIR:** 1.f

Documents a campaign abusing M365 device code authentication to register rogue Entra ID applications. Outlines detection queries for identity logs, steps to revoke malicious app registrations, and infrastructure hardening practices to prevent unauthorized OAuth consent.

Source: https://huntress.com/blog/device-code-phishing-m365-registrations?hnt=z77taakcinhb

## Gophish at Global Scale: Tracing a Multi-Continent Phishing Campaign

**PIR:** 1.a

Traces a widespread campaign utilizing the open-source Gophish framework across multiple continents. Details infrastructure mapping techniques, email header analysis, and network-level blocking strategies for security teams to identify and dismantle distributed phishing operations.

Source: https://censys.com/blog/gophish-at-global-scale-tracing-a-multi-continent-phishing-campaign

