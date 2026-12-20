# Daily phishing and identity campaigns

- **Report date:** 2026-12-10
- **Sources:** ketch OSINT (3 queries)

## Unmasking EvilTokens: Getting to the root of device code phishing

**PIR:** 1.b

EvilTokens represents a sophisticated evolution in device code phishing, bypassing traditional MFA by hijacking OAuth consent flows. This analysis reveals the technical mechanics behind the attack, including how attackers manipulate device authorization endpoints to steal valid access tokens. Infrastructure teams can implement conditional access policies and monitor for anomalous device registration patterns to mitigate this identity threat.

Source: https://microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing

## Device-code phishing campaign plants rogue devices in 305 Entra tenants

**PIR:** 1.g

A widespread campaign successfully registered hundreds of rogue devices across Entra ID tenants by exploiting device code authorization flows. The report details the attack chain, from initial phishing delivery to persistent access via compromised device identities. IT administrators should audit registered devices, enforce strict device compliance policies, and disable unnecessary OAuth consent permissions to prevent tenant takeover.

Source: https://bleepingcomputer.com/news/security/device-code-phishing-campaign-plants-rogue-devices-in-305-entra-tenants

## The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime

**PIR:** 1.d

This report dissects the underground infrastructure supporting modern phishing operations, detailing how threat actors rent domains, proxy services, and hosting environments to evade detection. IT defenders will find actionable indicators of compromise and architectural patterns to block at the network perimeter. Understanding these supply-chain dynamics is critical for hardening email gateways and DNS filtering policies against evolving evasion techniques.

Source: https://microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime

## M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrations

**PIR:** 1.g

This analysis tracks a coordinated M365 phishing operation that abused device code flows to inject unauthorized devices into corporate directories. By mapping the campaign’s infrastructure and TTPs, the report provides detection rules for SIEM and EDR platforms. Defenders are advised to implement just-in-time device onboarding, monitor for bulk registration anomalies, and restrict legacy authentication protocols.

Source: https://huntress.com/blog/device-code-phishing-m365-registrations

## Breaking the code: Multi-stage ‘code of conduct’ phishing campaign leads to AiTM token compromise

**PIR:** 1.a

This multi-stage campaign leverages deceptive HR-themed lures to deliver advanced Adversary-in-the-Middle proxies. Attackers capture live session cookies and MFA tokens in real-time, rendering passwordless and standard MFA controls ineffective. Defenders should prioritize deploying phishing-resistant MFA methods, implementing token binding, and monitoring for suspicious proxy traffic patterns to protect enterprise identity perimeters.

Source: https://microsoft.com/en-us/security/blog/2026/05/04/breaking-the-code-multi-stage-code-of-conduct-phishing-campaign-leads-to-aitm-token-compromise

## Inside an AI‑enabled device code phishing campaign

**PIR:** 1.b

Threat actors are increasingly leveraging generative AI to automate device code phishing at scale, dynamically generating convincing landing pages and adapting to user behavior. This breakdown examines how AI accelerates the attack lifecycle and evades traditional content filters. Infrastructure defenders must enhance behavioral analytics, restrict OAuth app consent flows, and deploy AI-driven detection models to counter these adaptive campaigns.

Source: https://microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign

## UK and partners expose Russian state-supported actors for new ‘zero-click’ phishing campaign targeting Western organisations

**PIR:** 1.f

Intelligence partners reveal a novel zero-click phishing technique that requires no user interaction, exploiting vulnerabilities in email rendering engines to deliver payloads. The campaign targets Western enterprises with highly tailored infrastructure. Defenders must prioritize patch management, deploy sandboxed email rendering, and implement network segmentation to contain potential zero-day exploitation attempts.

Source: https://ncsc.gov.uk/news/uk-and-partners-expose-russian-state-supported-actors-for-new-zero-click-phishing-campaign

## Storm-2372 conducts device code phishing campaign

**PIR:** 1.e

Attributed to the state-sponsored group Storm-2372, this campaign weaponizes device code phishing to target high-value government and defense contractors. The report outlines the group’s infrastructure reuse, custom phishing kits, and post-compromise lateral movement tactics. Infrastructure teams should monitor for known threat actor domains, enforce strict conditional access rules, and segment critical identity workloads.

Source: https://microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign

