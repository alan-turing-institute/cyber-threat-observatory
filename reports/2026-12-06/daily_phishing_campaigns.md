# Daily phishing and identity campaigns

- **Report date:** 2026-12-06
- **Sources:** ketch OSINT (3 queries)

## Unmasking EvilTokens: Getting to the root of device code phishing

**PIR:** 1.c

Researchers expose the EvilTokens campaign, which weaponizes OAuth device code flows to bypass multi-factor authentication. The article provides technical deep-dives into token interception mechanisms, demonstrates how attackers maintain persistent access via stolen refresh tokens, and outlines detection rules for SIEM and identity protection platforms to block malicious device code authorizations.

Source: https://microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing

## M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrations

**PIR:** 1.c

Huntress details a widespread campaign exploiting M365 device code authentication to register rogue devices across hundreds of Entra ID tenants. The analysis covers attacker TTPs for device registration abuse, highlights gaps in default conditional access policies, and provides step-by-step remediation guidance for infrastructure teams to audit device compliance and revoke unauthorized registrations.

Source: https://huntress.com/blog/device-code-phishing-m365-registrations

## The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime

**PIR:** 1.a

This report dissects the rapidly evolving phishing infrastructure ecosystem, detailing how threat actors leverage bulletproof hosting, domain generation algorithms, and compromised legitimate services to bypass traditional email security. IT defenders will find actionable indicators of compromise, architectural breakdowns of modern phishing kits, and mitigation strategies for detecting infrastructure-level anomalies before credential theft occurs.

Source: https://microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem

## Joint advisory: state-sponsored spear-phishing campaigns targeting critical infrastructure - SUVAT

**PIR:** 1.g

A Five Eyes joint advisory details coordinated state-sponsored spear-phishing operations targeting energy, transportation, and telecommunications sectors. The report catalogs malicious attachment types, phishing lures, and post-exploitation objectives, providing infrastructure defenders with threat hunting queries, network segmentation recommendations, and incident response playbooks tailored to critical national infrastructure environments.

Source: https://suvat.uk/blog/five-eyes-advisory.html

## Access granted: phishing with device code authorization for account takeover

**PIR:** 1.c

Proofpoint analyzes a sophisticated account takeover campaign leveraging device code authorization to circumvent traditional email phishing defenses. The article maps the attack lifecycle from initial prompt delivery to token exfiltration, emphasizing the need for enhanced monitoring of OAuth consent events and implementing just-in-time access controls to protect critical infrastructure accounts.

Source: https://proofpoint.com/us/blog/threat-insight/access-granted-phishing-device-code-authorization-account-takeover

## Inside an AI‑enabled device code phishing campaign

**PIR:** 1.d

This technical breakdown reveals how threat actors integrate generative AI to automate device code phishing at scale. The campaign dynamically generates context-aware prompts, bypasses behavioral analytics, and harvests tokens from enterprise environments. Defenders gain insights into AI-driven social engineering patterns, network telemetry indicators, and identity governance controls to neutralize automated token theft.

Source: https://microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign

## The risks of device code authentication for AI coding agents

**PIR:** 1.d

As AI coding agents proliferate, this advisory examines how device code authentication introduces new attack surfaces for identity compromise. The report outlines scenarios where automated agents inadvertently authorize malicious flows, recommends secure credential management practices for AI tooling, and provides infrastructure architects with guidelines to restrict device code usage to human-operated endpoints.

Source: https://microsoft.com/en-us/security/blog/2026/11/17/the-risks-of-device-code-authentication-for-ai-coding-agents

## CISA, NSA, FBI and Partners Warn Zimbra Collaboration Suite Users of Ongoing Russian State-Supported Malicious Threat Activity | CISA

**PIR:** 1.e

Federal agencies issue an urgent warning regarding active exploitation of Zimbra Collaboration Suite vulnerabilities by Russian state-supported actors. The advisory details phishing vectors used to deliver initial access payloads, outlines affected versions, and provides immediate patching guidance, network isolation steps, and forensic indicators for infrastructure teams managing legacy email and collaboration platforms.

Source: https://www.cisa.gov/news-events/news/cisa-nsa-fbi-and-partners-warn-zimbra-collaboration-suite-users-ongoing-russian-state-supported

