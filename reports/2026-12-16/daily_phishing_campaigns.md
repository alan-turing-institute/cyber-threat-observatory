# Daily phishing and identity campaigns

- **Report date:** 2026-12-16
- **Sources:** ketch OSINT (3 queries)

## Inside Tycoon2FA: How a leading AiTM phishing kit operated at scale

**PIR:** 1.b

A deep dive into the Tycoon2FA AiTM kit reveals how reverse-proxy techniques bypass multi-factor authentication by intercepting and relaying sessions in real time. The report provides technical indicators, deployment patterns, and mitigation strategies for identity teams to detect and block AiTM attacks across enterprise environments.

Source: https://microsoft.com/en-us/security/blog/2026/03/04/inside-tycoon2fa-how-a-leading-aitm-phishing-kit-operated-at-scale

## Unmasking EvilTokens: Getting to the root of device code phishing

**PIR:** 1.c

This technical breakdown exposes EvilTokens, a malicious framework exploiting Microsoft’s device code authentication flow to register rogue devices and steal access tokens. Defenders gain actionable insights into token theft mechanics, Entra ID registration anomalies, and configuration hardening steps to neutralize device-code abuse.

Source: https://microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing

## The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime

**PIR:** 1.e

This analysis dissects the underground infrastructure supporting large-scale phishing operations, detailing how threat actors leverage bulletproof hosting, domain generation algorithms, and proxy networks to evade takedowns. IT defenders can use these indicators to harden DNS filtering, implement infrastructure-based blocking, and improve threat hunting for compromised internal assets.

Source: https://microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime

## Device-code phishing campaign plants rogue devices in 305 Entra tenants

**PIR:** 1.c

Researchers document a widespread campaign abusing device code flows to silently register unauthorized devices across hundreds of Entra ID tenants. The article outlines detection queries for suspicious device registrations, token refresh patterns, and administrative controls to limit device consent and prevent lateral identity compromise.

Source: https://bleepingcomputer.com/news/security/device-code-phishing-campaign-plants-rogue-devices-in-305-entra-tenants

## Inside an AI‑enabled device code phishing campaign

**PIR:** 1.g

This report examines how attackers integrate generative AI to automate device code phishing lures, dynamically adapting prompts and landing pages to evade content filters. Infrastructure teams learn how AI-driven personalization increases success rates and how to deploy behavioral analytics and conditional access policies to counter automated identity theft.

Source: https://microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign

## Hostile Harbor Phishing Kit Launches a Scripted Account Takeover in Seconds

**PIR:** 1.a

Huntress researchers detail the Hostile Harbor kit, which automates account takeover by chaining credential harvesting with rapid session hijacking scripts. The post includes IOC lists, behavioral indicators for SIEM correlation, and identity governance recommendations to limit blast radius and enforce step-up authentication for sensitive actions.

Source: http://huntress.com/blog/hostile-harbor-phishing-kit

## UK and partners expose Russian state-supported actors for new ‘zero-click’ phishing campaign targeting Western organisations

**PIR:** 1.f

A joint intelligence disclosure reveals a zero-click phishing technique requiring no user interaction, leveraging exploit chains to deliver payloads via crafted links. The advisory shares threat actor TTPs, affected software versions, and network-level detection rules to help defenders patch vulnerabilities and monitor for silent execution artifacts.

Source: https://ncsc.gov.uk/news/uk-and-partners-expose-russian-state-supported-actors-for-new-zero-click-phishing-campaign

## High volume phishing campaign uses Microsoft 365 outage lures to target multiple industry sectors

**PIR:** 1.a

Attackers exploit real-time M365 service disruptions to distribute credential-harvesting emails mimicking official status pages. The analysis provides email headers, malicious URL patterns, and user education recommendations to reduce click-through rates and strengthen email authentication defenses against opportunistic phishing waves.

Source: https://microsoft.com/en-us/security/blog/2026/11/16/high-volume-phishing-campaign-uses-microsoft-365-outage-lures-target-multiple-industry-sectors-2

