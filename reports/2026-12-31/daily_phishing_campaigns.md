# Daily phishing and identity campaigns

- **Report date:** 2026-12-31
- **Sources:** ketch OSINT (3 queries)

## M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrations | Huntress

**PIR:** 1.j.3

Huntress researchers document a widespread M365 device code phishing campaign resulting in hundreds of unauthorized Entra ID application registrations. Attackers exploit the device code flow to register malicious apps, enabling persistent access and data exfiltration. The campaign highlights vulnerabilities in default cloud identity configurations. IT defenders should audit Entra ID app registrations, disable unnecessary device code flows, and implement alerting for anomalous OAuth consent grant

Source: https://www.huntress.com/blog/device-code-phishing-m365-registrations

## Microsoft 365 device code phishing campaign bypasses password stealing | RL Blog

**PIR:** 1.j.3

ReversingLabs analyzes a sophisticated Microsoft 365 device code phishing campaign that circumvents traditional password-stealing techniques. Attackers leverage OAuth device code flows to directly harvest authentication tokens, granting immediate access to cloud environments. This method bypasses multi-factor authentication and password policies, posing a severe risk to identity infrastructure. Defenders must monitor for suspicious device code registrations and enforce strict conditional access 

Source: https://www.reversinglabs.com/blog/device-code-phishing-campaign

## Unmasking EvilTokens: Getting to the root of device code phishing | Microsoft Security Blog

**PIR:** 1.j.3

Microsoft Threat Intelligence dissects the EvilTokens infrastructure, revealing the underlying mechanics of modern device code phishing campaigns. The analysis traces how attackers automate token harvesting, manage stolen credentials, and maintain persistent access across compromised environments. Defenders are advised to implement token revocation workflows, monitor for suspicious OAuth activity, and restrict device code flow permissions. Understanding the root infrastructure enables proactive 

Source: https://www.microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing/

## Inside an AI‑enabled device code phishing campaign

**PIR:** 1.h

This report details a significant escalation in threat actor sophistication, moving from static scripts to fully AI-driven phishing infrastructure. The campaign automates end-to-end device code phishing operations, enabling rapid scaling and dynamic content generation. Security teams must adapt detection strategies to identify AI-generated lures and monitor for automated token exchange patterns. Implementing conditional access policies and user training on device code prompts is critical to miti

Source: https://www.microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign-april-2026/

## Device Code Phishing is an Evolution in Identity Takeover | Proofpoint US

**PIR:** 1.j.3

Proofpoint examines how device code phishing has evolved into a primary vector for identity takeover. Unlike traditional credential harvesting, this technique directly targets authentication tokens, rendering password-based defenses obsolete. The report outlines attack infrastructure, targeting patterns, and mitigation strategies for enterprise environments. Security operations centers should prioritize token lifecycle monitoring, enforce just-in-time access controls, and deploy advanced email s

Source: https://www.proofpoint.com/us/blog/threat-insight/device-code-phishing-evolution-identity-takeover

## UK and partners expose Russian state-supported actors for new ‘zero-click’ phishing campaign targeting Western organisations

**PIR:** 1.i

UK NCSC and allied partners expose a sophisticated zero-click phishing campaign orchestrated by Russian state-supported actors. The campaign exploits undisclosed vulnerabilities to compromise Western organizations without user interaction, bypassing traditional email security controls. Infrastructure defenders must prioritize patch management, network segmentation, and advanced endpoint detection to mitigate zero-trust bypass attempts. Continuous threat intelligence sharing and proactive vulnera

Source: https://ncsc.gov.uk/news/uk-and-partners-expose-russian-state-supported-actors-for-new-zero-click-phishing-campaign

## High volume phishing campaign uses Microsoft 365 outage lures to target ...

**PIR:** 1.c

Microsoft Threat Intelligence identified a coordinated, high-volume phishing campaign targeting multiple sectors worldwide. Attackers disguised emails as legitimate Microsoft 365 service-health notifications to trick users into surrendering credentials. The campaign exploits organizational panic during perceived outages, bypassing standard email filters through sophisticated spoofing techniques. Defenders should monitor for anomalous login attempts and verify service status through official chan

Source: https://www.microsoft.com/en-us/security/blog/2026/11/16/high-volume-phishing-campaign-uses-microsoft-365-outage-lures-target-multiple-industry-sectors-2/

## How the LastPass TIME Team Fought Phishing in 2026 - LastPass

**PIR:** 1.c

The LastPass Threat Intelligence and Monitoring team shares insights on disrupting phishing and credential abuse campaigns throughout 2026. By focusing on early detection, defenders can dismantle malicious infrastructure before campaigns fully launch. The report highlights proactive monitoring techniques, threat hunting methodologies, and cross-industry collaboration to neutralize credential theft operations. Infrastructure teams should prioritize real-time credential monitoring and automated ta

Source: https://www.lastpass.com/resources/how-lastpass-time-team-protected-customers-2026

