# Daily phishing and identity campaigns

- **Report date:** 2026-12-13
- **Sources:** ketch OSINT (3 queries)

## M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrations | Huntress

**PIR:** 1.f

Details a widespread campaign exploiting Microsoft 365 device code authentication to register rogue Entra ID applications. Attackers bypass password-based defenses by prompting users to approve device code prompts, granting full tenant access. Infrastructure teams must audit Entra ID app registrations, enforce admin consent workflows, and monitor for unauthorized OAuth scopes to prevent identity takeover.

Source: https://www.huntress.com/blog/device-code-phishing-m365-registrations

## Unmasking EvilTokens: Getting to the root of device code phishing | Microsoft Security Blog

**PIR:** 1.f

Dives into the technical mechanics of EvilTokens, a framework enabling device code phishing that captures long-lived access tokens without requiring passwords. The analysis covers token theft workflows, MFA bypass techniques, and detection signatures for SIEM and EDR platforms. Defenders are advised to restrict device code flows and implement token-bound conditional access policies.

Source: https://www.microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing/

## Trusted Until the Last Click: The Live Proxy Behind a Fake AI Invite

**PIR:** 1.e

Analyzes a sophisticated live-proxy phishing operation leveraging fake AI meeting invites to bypass traditional URL filtering. Attackers route victim traffic through legitimate cloud infrastructure, maintaining session persistence and evading proxy-based security controls. Defenders should monitor for anomalous OAuth consent requests, implement conditional access policies restricting device code flows, and deploy AI-driven email authentication to detect synthetic invite patterns.

Source: https://infoblox.com/blog/threat-intelligence/2026/12/trusted-until-the-last-click-the-live-proxy-behind-a-fake-ai-invite

## Breaking the code: Multi-stage ‘code of conduct’ phishing campaign leads to AiTM token compromise

**PIR:** 1.e

Examines a multi-stage phishing campaign using a deceptive code of conduct theme to deploy Adversary-in-the-Middle proxies. Attackers capture live session cookies and MFA tokens, enabling persistent access even with password resets. Recommendations include deploying FIDO2 security keys, monitoring for impossible travel, and implementing token lifetime restrictions.

Source: https://microsoft.com/en-us/security/blog/2026/05/04/breaking-the-code-multi-stage-code-of-conduct-phishing-campaign-leads-to-aitm-token-compromise

## The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime

**PIR:** 1.h

Maps the underground ecosystem powering global phishing operations, revealing how threat actors leverage compromised legitimate domains, cloud hosting, and CDN services to host credential harvesting pages. The report provides IOCs, infrastructure attribution techniques, and defensive strategies for blocking dynamic phishing domains and detecting infrastructure reuse across campaigns.

Source: https://microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime

## Device Code Phishing is an Evolution in Identity Takeover | Proofpoint US

**PIR:** 1.j

Explores how device code phishing has evolved into a primary vector for enterprise identity takeover. The article outlines attacker TTPs for abusing OAuth 2.0 device authorization grants, bypassing traditional email security, and maintaining persistence. IT defenders should prioritize zero-trust identity architectures, enforce strict consent policies, and monitor for anomalous device code approvals.

Source: https://www.proofpoint.com/us/blog/threat-insight/device-code-phishing-evolution-identity-takeover

## Microsoft 365 device code phishing campaign bypasses password stealing | RL Blog

**PIR:** 1.f

Analyzes a campaign that shifts focus from credential harvesting to direct device code exploitation, effectively rendering password-based security controls obsolete. The report details how attackers automate device code prompts and leverage legitimate Microsoft endpoints to authenticate. Defenders must implement application consent policies and deploy behavioral analytics to detect automated OAuth flows.

Source: https://www.reversinglabs.com/blog/device-code-phishing-campaign

## UK and partners expose Russian state-supported actors for new ‘zero-click’ phishing campaign targeting Western organisations

**PIR:** 1.g

Uncovers a state-sponsored zero-click phishing campaign targeting Western organizations through maliciously crafted documents and exploit kits. The operation bypasses user interaction entirely, leveraging unpatched vulnerabilities to establish initial access. Infrastructure teams should prioritize patch management, deploy network segmentation, and monitor for lateral movement indicators post-exploitation.

Source: https://ncsc.gov.uk/news/uk-and-partners-expose-russian-state-supported-actors-for-new-zero-click-phishing-campaign

