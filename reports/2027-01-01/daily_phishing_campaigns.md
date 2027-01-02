# Daily phishing and identity campaigns

- **Report date:** 2027-01-01
- **Sources:** ketch OSINT (3 queries)

## Inside an AI‑enabled device code phishing campaign

**PIR:** 1.d

Attackers are leveraging generative AI to automate device code phishing at scale. AI tools dynamically generate authentication prompts and manage session tokens, significantly increasing compromise rates. Infrastructure teams should deploy behavioral analytics to detect rapid, automated consent requests, enforce strict OAuth app registration policies, and educate users on recognizing AI-crafted authorization lures.

Source: https://www.microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign-april-2026/

## Device Code Phishing is an Evolution in Identity Takeover

**PIR:** 1.c

Threat actors are rapidly adopting device code phishing to bypass traditional email filters and MFA. This technique tricks users into authorizing OAuth tokens via QR codes or short URLs, granting attackers persistent access to M365 and other cloud environments. Defenders must monitor for anomalous OAuth consent grants, restrict device code flows where possible, and implement conditional access policies.

Source: https://www.proofpoint.com/us/blog/threat-insight/device-code-phishing-evolution-identity-takeover

## Access granted: phishing with device code authorization for account ...

**PIR:** 1.c

Multiple threat clusters are exploiting OAuth device code authorization to hijack M365 accounts. Successful lures grant attackers full mailbox and directory access, enabling data exfiltration and lateral movement. Defenders must audit third-party app permissions, disable unnecessary device code flows, and implement real-time alerting for suspicious consent grants across identity providers.

Source: https://www.proofpoint.com/us/blog/threat-insight/access-granted-phishing-device-code-authorization-account-takeover

## UK and partners expose Russian state-supported actors for new ‘zero-click’ phishing campaign targeting Western organisations

**PIR:** 1.e

State-sponsored groups are deploying zero-click phishing techniques that require no user interaction, exploiting vulnerabilities in email clients and messaging apps. Defenders must prioritize patching, implement application allowlisting, and deploy endpoint detection and response solutions to catch post-exploitation activity. Network segmentation and strict egress filtering are critical to limit lateral movement.

Source: https://ncsc.gov.uk/news/uk-and-partners-expose-russian-state-supported-actors-for-new-zero-click-phishing-campaign

## Storm-2372 conducts device code phishing campaign

**PIR:** 1.c

The Storm-2372 threat actor is actively targeting organizations with device code phishing lures mimicking WhatsApp, Signal, and Teams. These campaigns bypass traditional email security by leveraging instant messaging platforms. Defenders should monitor for anomalous OAuth consent events, restrict device code flows, and implement user training focused on recognizing messaging app phishing attempts.

Source: https://www.microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign/

## The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime

**PIR:** 1.f

This report maps the underground infrastructure supporting large-scale phishing operations, including bulletproof hosting, domain generation algorithms, and proxy networks. IT defenders can leverage these IOCs to block malicious domains at the DNS and proxy layers, enhance email gateway filtering, and integrate threat intelligence feeds to disrupt attacker supply chains.

Source: https://microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime

## High volume phishing campaign uses Microsoft 365 outage lures to target multiple industry sectors

**PIR:** 1.g

Cybercriminals are capitalizing on M365 service disruptions to deploy mass phishing campaigns. These lures mimic official outage notifications, tricking users into credential harvesting sites. Infrastructure teams should monitor for spikes in login failures, enforce MFA with phishing-resistant methods, and deploy URL filtering to block spoofed Microsoft domains.

Source: https://microsoft.com/en-us/security/blog/2026/11/16/high-volume-phishing-campaign-uses-microsoft-365-outage-lures-target-multiple-industry-sectors-2

## Gophish at Global Scale: Tracing a Multi-Continent Phishing Campaign

**PIR:** 1.a

Researchers tracked a widespread campaign utilizing the open-source Gophish toolkit across multiple continents. The campaign demonstrates how accessible phishing frameworks enable low-skill actors to launch sophisticated attacks. Infrastructure defenders should monitor for Gophish-specific IOCs, enforce strict email authentication, and deploy advanced phishing detection tools.

Source: https://censys.com/blog/gophish-at-global-scale-tracing-a-multi-continent-phishing-campaign

