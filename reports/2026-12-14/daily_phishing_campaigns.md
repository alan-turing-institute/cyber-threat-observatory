# Daily phishing and identity campaigns

- **Report date:** 2026-12-14
- **Sources:** ketch OSINT (3 queries)

## M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrations | Huntress

**PIR:** 1.c.1

This Huntress analysis details a widespread campaign exploiting Microsoft 365 device code authentication flows to register rogue Entra ID applications. Attackers trick users into authorizing malicious apps, granting persistent API access without passwords. Defenders must audit Entra ID consent policies, enforce admin consent requirements, and monitor for unusual device code grant events. The article outlines detection queries for Microsoft Graph and recommends conditional access rules to mitigat

Source: https://www.huntress.com/blog/device-code-phishing-m365-registrations

## Hostile Harbor Phishing Kit: Scripted Account Takeover | Huntress

**PIR:** 1.b.2

Huntress researchers dissect the Hostile Harbor phishing kit, revealing automated scripts that facilitate rapid account takeover post-initial compromise. The kit leverages dynamic form generation and session hijacking techniques to bypass standard web application firewalls. Infrastructure defenders should monitor for anomalous POST requests to known kit endpoints and implement strict session validation. The report provides IOCs, network signatures, and architectural diagrams to aid in blocking k

Source: https://www.huntress.com/blog/hostile-harbor-phishing-kit

## Unmasking EvilTokens: Getting to the root of device code phishing | Microsoft Security Blog

**PIR:** 1.c.3

Microsoft researchers trace the root cause of device code phishing to the EvilTokens toolkit, which automates token theft and session persistence. The campaign abuses OAuth 2.0 device authorization grants to bypass MFA. The report details network indicators, malicious redirect URIs, and token validation bypasses. Infrastructure teams should implement strict OAuth scope restrictions, monitor for suspicious device code flows, and deploy token binding controls to neutralize stolen credentials.

Source: https://www.microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing/

## The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime | Microsoft Security Blog

**PIR:** 1.a.1

Microsoft Security researchers map the underground infrastructure supporting global phishing operations, highlighting shared hosting providers, bulletproof domains, and CDN abuse. The report emphasizes how threat actors rotate infrastructure rapidly to evade takedowns. IT defenders can leverage passive DNS, certificate transparency logs, and threat intelligence feeds to identify emerging phishing networks. The analysis provides actionable guidance for blocking infrastructure at the network perim

Source: https://www.microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime/

## Tracking BigBear 2.0 Evilginx2 Phishing Campaign | CloudSEK

**PIR:** 1.e.1

CloudSEK tracks the BigBear 2.0 campaign utilizing Evilginx2, a reverse proxy phishing tool that captures MFA tokens by sitting between users and legitimate login pages. The analysis reveals infrastructure patterns, including fast-flux DNS and compromised legitimate domains. Defenders should deploy browser isolation, monitor for proxy-based authentication anomalies, and block known Evilginx2 signatures. The report includes network IOCs and detection logic for identifying proxy-mediated credentia

Source: https://www.cloudsek.com/blog/tracking-bigbear-2-0-evilginx2-phishing-campaign

## Device Code Phishing is an Evolution in Identity Takeover | Proofpoint US

**PIR:** 1.f.1

Proofpoint analyzes the strategic shift toward device code phishing as a primary vector for identity takeover. Attackers exploit the convenience of device code flows to circumvent password-based defenses and MFA. The report outlines campaign tactics, user targeting methods, and infrastructure reuse patterns. IT teams should prioritize user education on device code prompts, enforce strict consent policies, and deploy behavioral analytics to detect anomalous authentication requests across enterpri

Source: https://www.proofpoint.com/us/blog/threat-insight/device-code-phishing-evolution-identity-takeover

## The Infrastructure Behind Phishing | Zerot Security Research

**PIR:** 1.a.3

Zerot Security Research examines the technical foundations of modern phishing campaigns, focusing on domain registration patterns, hosting provider abuse, and SSL certificate manipulation. The study highlights how attackers leverage cloud services and free hosting to scale operations. Infrastructure defenders can improve detection by analyzing WHOIS data, monitoring certificate transparency feeds, and implementing DNS sinkholing. The article provides a framework for proactive infrastructure thre

Source: https://research.zerot-security.com/the-infrastructure-behind-phishing/

## Inside an AI‑enabled device code phishing campaign | Microsoft Security Blog

**PIR:** 1.d.1

Microsoft researchers document an AI-driven campaign that automates device code phishing at scale, using generative models to craft highly convincing prompts and landing pages. The attack chain combines AI-generated content with automated token harvesting infrastructure. Defenders should monitor for rapid domain registration spikes, analyze AI-generated text patterns in phishing emails, and strengthen endpoint detection for automated browser interactions. The report provides technical indicators

Source: https://www.microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign-april-2026/

