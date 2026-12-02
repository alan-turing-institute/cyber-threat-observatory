# Daily phishing and identity campaigns

- **Report date:** 2026-12-01
- **Sources:** ketch OSINT (3 queries)

## The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime

**PIR:** 1.a

Examines the underground infrastructure powering global phishing operations, detailing domain generation algorithms, bulletproof hosting networks, and proxy chains. Infrastructure defenders can leverage these indicators to block malicious DNS resolutions, sinkhole phishing domains, and harden email gateway filters against emerging infrastructure patterns.

Source: https://microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime

## Unmasking EvilTokens: Getting to the root of device code phishing

**PIR:** 1.c

Dissects the EvilTokens toolkit, revealing how threat actors exploit OAuth device code flows to bypass MFA and harvest long-lived access tokens. The analysis provides network-level detection signatures, proxy traffic patterns, and identity governance controls to mitigate token theft and unauthorized session persistence.

Source: https://microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing

## One Gate, Many Payloads: A Dual-Use Kit for Phishing and Remote Access

**PIR:** 1.g

Analyzes a dual-use phishing and remote access kit that automates credential harvesting and C2 deployment. The report maps infrastructure pivoting techniques, reverse proxy configurations, and payload delivery mechanisms, offering defenders actionable network segmentation strategies and endpoint telemetry rules to disrupt attacker staging environments.

Source: https://infoblox.com/blog/threat-intelligence/2026/12/one-gate-many-payloads-a-dual-use-kit-for-phishing-and-remote-access

## Inside an AI‑enabled device code phishing campaign

**PIR:** 1.e

Reveals how AI-driven automation scales device code phishing by dynamically generating authentication prompts and managing victim interactions. Defenders are advised to monitor for automated OAuth consent requests, implement behavioral analytics on login flows, and restrict device code grant usage to approved applications.

Source: https://www.microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign-april-2026/

## Resurgence of a multi‑stage AiTM phishing and BEC campaign abusing SharePoint

**PIR:** 1.b

Details a sophisticated Adversary-in-the-Middle campaign leveraging SharePoint abuse to intercept MFA prompts and exfiltrate session cookies. Infrastructure teams can implement conditional access policies, monitor for anomalous SharePoint API calls, and deploy reverse proxy detection to neutralize token replay attacks.

Source: https://microsoft.com/en-us/security/blog/2026/01/21/multistage-aitm-phishing-bec-campaign-abusing-sharepoint

## Microsoft 365 Device Code Phishing Campaign Bypasses Password Theft ...

**PIR:** 1.c

Documents an active campaign exploiting Microsoft’s Device Authorization Grant to achieve near-invisible account takeovers. The breakdown includes network traffic indicators, phishing kit infrastructure, and M365 audit log queries to detect OAuth abuse and revoke compromised tokens before lateral movement occurs.

Source: https://cybersecuritynews.com/microsoft-365-device-code-phishing-campaign/

## Device Code Phishing is an Evolution in Identity Takeover

**PIR:** 1.c

Explores the rapid proliferation of device code phishing toolkits and PhaaS models that circumvent traditional MFA. The article outlines identity-centric defense strategies, including OAuth scope restrictions, device compliance validation, and real-time token lifecycle monitoring to protect enterprise authentication pipelines.

Source: https://www.proofpoint.com/us/blog/threat-insight/device-code-phishing-evolution-identity-takeover

## Device Code Phishing Hits 340+ Microsoft 365 Orgs Across Five Countries ...

**PIR:** 1.c

Reports widespread OAuth abuse targeting Microsoft 365 tenants, enabling persistent token hijacking across multiple regions. Infrastructure defenders should prioritize zero-trust identity architectures, enforce strict consent policies, and deploy continuous authentication monitoring to mitigate large-scale identity compromise campaigns.

Source: https://thehackernews.com/2026/03/device-code-phishing-hits-340-microsoft.html

