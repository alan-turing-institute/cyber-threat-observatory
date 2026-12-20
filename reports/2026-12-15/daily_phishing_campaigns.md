# Daily phishing and identity campaigns

- **Report date:** 2026-12-15
- **Sources:** ketch OSINT (3 queries)

## Inside an AI‑enabled device code phishing campaign

**PIR:** 1.d.1

Examines how threat actors use AI to craft highly convincing prompts for OAuth device code flows, bypassing traditional MFA. Details the technical mechanics of token interception and tenant registration abuse. Critical for identity architects implementing conditional access policies and monitoring for anomalous device registrations.

Source: https://microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign

## The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime

**PIR:** 1.a.1

Analyzes the underground infrastructure supporting global phishing operations, detailing domain registration patterns, hosting providers, and proxy networks. Essential for defenders implementing DNS sinkholing, threat intelligence feeds, and network-level blocking strategies to disrupt attacker supply chains before credential theft occurs.

Source: https://microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime

## Breaking the code: Multi-stage ‘code of conduct’ phishing campaign leads to AiTM token compromise

**PIR:** 1.c.2

Dissects a sophisticated multi-stage campaign using fake corporate compliance portals to deploy Adversary-in-the-Middle proxies. Explains how session tokens are captured in real-time, rendering password-based MFA ineffective. Provides mitigation strategies including FIDO2 enforcement and token lifetime restrictions.

Source: https://microsoft.com/en-us/security/blog/2026/05/04/breaking-the-code-multi-stage-code-of-conduct-phishing-campaign-leads-to-aitm-token-compromise

## Device-code phishing campaign plants rogue devices in 305 Entra tenants

**PIR:** 1.d.2

Details a targeted campaign exploiting the OAuth device authorization flow to register unauthorized devices across hundreds of Entra ID tenants. Outlines detection queries for anomalous device compliance states and registration spikes. Essential for cloud identity teams hardening device trust policies and monitoring tenant onboarding events.

Source: https://bleepingcomputer.com/news/security/device-code-phishing-campaign-plants-rogue-devices-in-305-entra-tenants

## Unmasking EvilTokens: Getting to the root of device code phishing

**PIR:** 1.c.3

Investigates the EvilTokens toolkit used to automate device code phishing and session hijacking. Covers infrastructure pivoting, proxy deployment, and token exfiltration techniques. Offers defensive guidance on blocking known proxy domains, implementing certificate pinning, and deploying endpoint detection for token-stealing behaviors.

Source: https://microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing

## Gophish at Global Scale: Tracing a Multi-Continent Phishing Campaign

**PIR:** 1.b.2

Maps a widespread campaign leveraging the open-source Gophish framework across multiple continents. Highlights infrastructure reuse, email header anomalies, and landing page patterns. Provides actionable indicators for SOC teams to tune email security gateways and deploy behavioral analytics for early detection.

Source: https://censys.com/blog/gophish-at-global-scale-tracing-a-multi-continent-phishing-campaign

## High volume phishing campaign uses Microsoft 365 outage lures to target multiple industry sectors

**PIR:** 1.b.1

Breaks down a high-volume campaign exploiting perceived Microsoft 365 service disruptions to harvest credentials. Covers lure construction, distribution vectors, and target sector analysis. Guides defenders in updating email filtering rules, user awareness training, and incident response playbooks for service-outage-themed attacks.

Source: https://microsoft.com/en-us/security/blog/2026/11/16/high-volume-phishing-campaign-uses-microsoft-365-outage-lures-target-multiple-industry-sectors-2

## UK and partners expose Russian state-supported actors for new ‘zero-click’ phishing campaign targeting Western organisations

**PIR:** 1.e.1

Reveals a state-backed campaign utilizing zero-click exploitation techniques disguised as phishing vectors to infiltrate Western organizations. Analyzes delivery mechanisms, vulnerability chains, and attribution indicators. Advises infrastructure defenders on patch management, network segmentation, and advanced threat hunting for fileless execution patterns.

Source: https://ncsc.gov.uk/news/uk-and-partners-expose-russian-state-supported-actors-for-new-zero-click-phishing-campaign

