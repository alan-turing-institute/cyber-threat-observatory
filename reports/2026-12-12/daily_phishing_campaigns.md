# Daily phishing and identity campaigns

- **Report date:** 2026-12-12
- **Sources:** ketch OSINT (3 queries)

## Unmasking EvilTokens: Getting to the root of device code phishing

**PIR:** 1.c

This technical deep dive examines the EvilTokens framework, which automates device code phishing to harvest long-lived access tokens. The report details how attackers manipulate OAuth 2.0 flows to maintain persistent access without triggering MFA. Defenders should disable unnecessary device code grants, implement token lifetime restrictions, and deploy identity protection rules to detect anomalous consent and token refresh patterns.

Source: https://microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing

## The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime

**PIR:** 1.e

This analysis maps the underground infrastructure supporting large-scale phishing operations, detailing how threat actors leverage bulletproof hosting, domain generation algorithms, and compromised legitimate services to evade takedowns. IT defenders can use these indicators to enhance DNS sinkholing, block malicious ASN ranges, and implement stricter email authentication policies. The report highlights infrastructure-sharing patterns across multiple threat groups, offering actionable IOCs for n

Source: https://microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime

## Breaking the code: Multi-stage ‘code of conduct’ phishing campaign leads to AiTM token compromise

**PIR:** 1.b

Attackers deployed a multi-stage phishing campaign using fake corporate compliance portals to harvest real-time authentication tokens via live proxy techniques. The campaign bypassed MFA by capturing session cookies and OAuth tokens during active user logins. Defenders should prioritize deploying AiTM detection tools, enforcing conditional access policies that validate device compliance, and monitoring for anomalous token issuance patterns in Entra ID logs.

Source: https://microsoft.com/en-us/security/blog/2026/05/04/breaking-the-code-multi-stage-code-of-conduct-phishing-campaign-leads-to-aitm-token-compromise

## Inside an AI‑enabled device code phishing campaign

**PIR:** 1.c

Attackers utilized AI-generated landing pages to distribute device code authorization prompts, tricking users into granting OAuth consent to malicious applications. This technique bypasses traditional credential harvesting by directly compromising identity tokens. Defenders must enforce strict OAuth app consent policies, monitor for unauthorized device registrations in Entra ID, and restrict device code flows to approved corporate applications only.

Source: https://microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign

## Device-code phishing campaign plants rogue devices in 305 Entra tenants

**PIR:** 1.c

A widespread campaign successfully registered hundreds of rogue devices across Entra ID tenants by exploiting device code authorization flows. These devices were used to establish persistent access and evade conditional access restrictions. IT administrators should audit device registration logs, enforce device compliance requirements for authentication, and implement automated alerts for bulk device additions from unmanaged locations.

Source: https://bleepingcomputer.com/news/security/device-code-phishing-campaign-plants-rogue-devices-in-305-entra-tenants

## Trusted Until the Last Click: The Live Proxy Behind a Fake AI Invite

**PIR:** 1.b

This campaign exploits AI-generated calendar invites to lure users into live proxy phishing pages that mirror legitimate Microsoft 365 login flows. By routing traffic through trusted CDN infrastructure, attackers evade traditional URL filtering. Network defenders should inspect TLS handshake anomalies, monitor for unexpected proxy headers, and implement DNS-level blocking for newly registered domains mimicking corporate branding.

Source: https://infoblox.com/blog/threat-intelligence/2026/12/trusted-until-the-last-click-the-live-proxy-behind-a-fake-ai-invite

## UK and partners expose Russian state-supported actors for new ‘zero-click’ phishing campaign targeting Western organisations

**PIR:** 1.g

Intelligence sharing reveals a state-sponsored campaign using zero-click exploitation techniques disguised as phishing payloads to compromise high-value targets. Unlike traditional phishing, this method requires no user interaction, leveraging unpatched vulnerabilities in email clients and document parsers. Infrastructure defenders must prioritize patch management, deploy endpoint detection with exploit mitigation features, and monitor for suspicious process spawning indicative of zero-day execu

Source: https://ncsc.gov.uk/news/uk-and-partners-expose-russian-state-supported-actors-for-new-zero-click-phishing-campaign

## High volume phishing campaign uses Microsoft 365 outage lures to target multiple industry sectors

**PIR:** 1.a

Threat actors capitalized on a recent M365 service disruption to distribute mass phishing emails impersonating Microsoft support. The campaign leveraged urgency and fake service status pages to harvest credentials. Infrastructure teams should monitor for spikes in login failures, validate email sender reputation via DMARC/DKIM, and educate users on verifying official outage communications through trusted channels rather than email links.

Source: https://microsoft.com/en-us/security/blog/2026/11/16/high-volume-phishing-campaign-uses-microsoft-365-outage-lures-target-multiple-industry-sectors-2

