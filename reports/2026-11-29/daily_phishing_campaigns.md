# Daily phishing and identity campaigns

- **Report date:** 2026-11-29
- **Sources:** ketch OSINT (3 queries)

## Inside an AI‑enabled device code phishing campaign

**PIR:** 1.j.3

This campaign represents a significant escalation in threat sophistication, transitioning from static scripts to AI-driven infrastructure and end-to-end automation. Attackers exploit OAuth device code flows to bypass traditional password-based defenses. Defenders must implement strict consent policies, monitor for suspicious device code authorizations, and deploy AI-aware detection rules to identify automated phishing infrastructure.

Source: https://www.microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign-april-2026/

## Unmasking EvilTokens: Getting to the root of device code phishing | Microsoft Security Blog

**PIR:** 1.j.3

EvilTokens represents a sophisticated evolution of device code phishing, utilizing custom infrastructure to automate token theft and persistence. The campaign exploits gaps in OAuth consent workflows to maintain long-term access. Defenders must prioritize zero-trust identity architectures, enforce strict app consent policies, and leverage Microsoft Defender for Identity to detect and revoke malicious tokens rapidly.

Source: https://www.microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing/

## High volume phishing campaign uses Microsoft 365 outage lures to target ...

**PIR:** 1.d

Threat actors launched a coordinated, high-volume phishing campaign leveraging fake Microsoft 365 service-health notifications. The campaign targets multiple industry sectors worldwide, exploiting organizational panic during perceived outages to harvest credentials. Infrastructure defenders should monitor for anomalous login attempts, verify service status through official channels, and enforce conditional access policies to mitigate credential theft.

Source: https://www.microsoft.com/en-us/security/blog/2026/11/16/high-volume-phishing-campaign-uses-microsoft-365-outage-lures-target-multiple-industry-sectors-2/

## Joint advisory: state-sponsored spear-phishing campaigns targeting critical infrastructure - SUVAT

**PIR:** 1.a

A Five Eyes joint advisory highlights coordinated state-sponsored spear-phishing campaigns specifically targeting critical infrastructure sectors. Attackers use highly tailored lures and malicious attachments to establish initial access. Defenders should enhance email filtering, segment critical systems, monitor for lateral movement indicators, and align incident response playbooks with national cybersecurity guidance.

Source: https://suvat.uk/blog/five-eyes-advisory.html

## Device Code Phishing is an Evolution in Identity Takeover | Proofpoint US

**PIR:** 1.j.3

Device code phishing continues to evolve as a primary vector for identity takeover, circumventing multi-factor authentication and password resets. Attackers leverage legitimate OAuth endpoints to obtain long-lived access tokens. Security teams should audit third-party app permissions, enforce just-in-time access, and deploy identity protection solutions that flag anomalous token issuance patterns.

Source: https://www.proofpoint.com/us/blog/threat-insight/device-code-phishing-evolution-identity-takeover

## Microsoft 365 device code phishing campaign bypasses password stealing | RL Blog

**PIR:** 1.j.3

This analysis details how threat actors bypass traditional credential harvesting by targeting the Microsoft 365 device code authentication flow. By redirecting users to legitimate Microsoft login pages, attackers capture authorization codes that grant direct account access. Infrastructure defenders should implement application consent policies, restrict device code flows to managed devices, and monitor for unauthorized token grants.

Source: https://www.reversinglabs.com/blog/device-code-phishing-campaign

## Access granted: phishing with device code authorization for account takeover | Proofpoint US

**PIR:** 1.j.3

This report examines how attackers leverage device code authorization flows to achieve account takeover without stealing passwords. By manipulating user consent on legitimate authentication portals, threat actors obtain valid access tokens. IT infrastructure teams should implement continuous authentication monitoring, restrict OAuth app registrations, and educate users on recognizing device code phishing prompts.

Source: https://www.proofpoint.com/us/blog/threat-insight/access-granted-phishing-device-code-authorization-account-takeover

## Russian hackers exploit Zimbra flaw in Ukrainian govt attacks

**PIR:** 1.h

APT28 leveraged a critical vulnerability in Zimbra Collaboration Suite to compromise Ukrainian government networks, often preceded by targeted phishing emails. The campaign demonstrates the convergence of social engineering and zero-day exploitation. Infrastructure defenders must prioritize patch management for collaboration platforms, deploy network segmentation, and monitor for anomalous outbound traffic indicative of command-and-control activity.

Source: https://www.bleepingcomputer.com/news/security/russian-apt28-military-hackers-exploit-zimbra-flaw-in-ukrainian-govt-attacks/

