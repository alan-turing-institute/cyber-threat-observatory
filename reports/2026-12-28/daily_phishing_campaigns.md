# Daily phishing and identity campaigns

- **Report date:** 2026-12-28
- **Sources:** ketch OSINT (3 queries)

## Joint advisory: state-sponsored spear-phishing campaigns targeting critical infrastructure

**PIR:** 1.b

A Five Eyes joint advisory warns critical infrastructure operators of state-sponsored spear-phishing campaigns targeting energy, transport, and water sectors. The report details advanced lures, infrastructure indicators, and sector-specific targeting patterns. Defenders receive actionable guidance on email gateway tuning, identity protection controls, and incident response procedures to safeguard national infrastructure against coordinated credential harvesting efforts.

Source: https://suvat.uk/blog/five-eyes-advisory.html

## The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime

**PIR:** 1.h

Microsoft researchers dissect the underground infrastructure supporting global phishing operations, mapping domain registration patterns, hosting providers, and proxy networks. The report highlights how threat actors rapidly provision and rotate assets to evade takedowns, offering defenders actionable indicators for DNS sinkholing, certificate transparency monitoring, and upstream blocking strategies.

Source: https://microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime

## Inside an AI‑enabled device code phishing campaign

**PIR:** 1.g

Microsoft details a sophisticated campaign exploiting the OAuth device code authorization flow, enhanced by AI-generated landing pages and dynamic content. Attackers bypass traditional email filters by directing users to legitimate Microsoft login portals, capturing session tokens for account takeover. The analysis provides defenders with telemetry patterns, conditional access policy recommendations, and detection rules for monitoring anomalous device code requests.

Source: https://microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign

## Access granted: phishing with device code authorization for account takeover

**PIR:** 1.j.3

Proofpoint analyzes a rising trend where attackers abuse device code authorization to bypass traditional phishing defenses and achieve account takeover. By directing victims to official login portals, threat actors capture valid tokens without handling passwords directly. The report provides detection logic for SIEM platforms, conditional access policy templates, and user awareness strategies to mitigate token-based identity theft.

Source: https://proofpoint.com/us/blog/threat-insight/access-granted-phishing-device-code-authorization-account-takeover

## M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrations

**PIR:** 1.g

Huntress documents a campaign exploiting M365 device code flows to register hundreds of rogue Entra ID applications. Attackers leverage compromised credentials to deploy malicious apps that exfiltrate data and maintain persistence. Infrastructure defenders gain visibility into application consent monitoring, Entra ID audit log analysis, and automated response playbooks to revoke unauthorized registrations and secure identity infrastructure.

Source: https://huntress.com/blog/device-code-phishing-m365-registrations?hnt=z77taakcinhb

## Gophish at Global Scale: Tracing a Multi-Continent Phishing Campaign

**PIR:** 1.a

Censys analysts track a widespread campaign leveraging the open-source Gophish framework across multiple continents. By correlating certificate transparency logs, IP reputation data, and web server fingerprints, the report reveals how attackers scale credential harvesting operations. Infrastructure defenders gain insights into detecting Gophish deployments, identifying shared hosting abuse, and implementing network-level controls to disrupt campaign infrastructure.

Source: https://censys.com/blog/gophish-at-global-scale-tracing-a-multi-continent-phishing-campaign

## Trusted Until the Last Click: The Live Proxy Behind a Fake AI Invite

**PIR:** 1.e

Infoblox researchers expose a phishing technique using live proxy servers to mirror legitimate AI collaboration platforms in real time. Attackers intercept and forward traffic, maintaining trusted SSL certificates and UI elements to harvest credentials. The report outlines DNS resolution anomalies, proxy header artifacts, and network monitoring strategies to identify and block live proxy infrastructure before credential compromise occurs.

Source: https://infoblox.com/blog/threat-intelligence/2026/12/trusted-until-the-last-click-the-live-proxy-behind-a-fake-ai-invite

## Storm-2372 conducts device code phishing campaign

**PIR:** 1.b

Microsoft tracks Storm-2372, a state-sponsored threat actor, deploying targeted device code phishing against government and defense contractors. The campaign leverages customized lures and legitimate OAuth endpoints to harvest high-value credentials. Defenders receive threat actor TTPs, infrastructure indicators, and guidance on hardening identity providers, monitoring for suspicious device code flows, and implementing multi-factor authentication safeguards.

Source: https://microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign

