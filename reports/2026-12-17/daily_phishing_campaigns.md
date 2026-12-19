# Daily phishing and identity campaigns

- **Report date:** 2026-12-17
- **Sources:** ketch OSINT (3 queries)

## Joint advisory: state-sponsored spear-phishing campaigns targeting critical infrastructure

**PIR:** 1.i

A Five Eyes joint advisory warns of state-sponsored spear-phishing campaigns actively targeting energy, transport, and water sectors. The threat actors utilize highly tailored lures, compromised vendor credentials, and advanced obfuscation to infiltrate operational technology environments. Critical infrastructure operators must enforce strict email authentication, segment OT networks, and validate all third-party access requests immediately.

Source: https://suvat.uk/blog/five-eyes-advisory.html

## Unmasking EvilTokens: Getting to the root of device code phishing | Microsoft Security Blog

**PIR:** 1.h

Researchers expose the EvilTokens campaign, which exploits Microsoft device code authentication flows to bypass multi-factor authentication. The report outlines attack mechanics, compromised tenant patterns, and mitigation steps for Entra ID administrators. Defenders should review conditional access policies, monitor for anomalous device registrations, and educate users on verifying authentication prompts.

Source: https://www.microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing/

## Device-code phishing campaign plants rogue devices in 305 Entra tenants

**PIR:** 1.h

A widespread device-code phishing campaign has successfully registered hundreds of rogue devices across Entra ID tenants, granting attackers persistent access. The report highlights how attackers abuse the device authorization grant flow to evade traditional email security controls. Administrators must audit registered devices, restrict device registration policies, and deploy alerts for unusual authentication method changes.

Source: https://bleepingcomputer.com/news/security/device-code-phishing-campaign-plants-rogue-devices-in-305-entra-tenants

## The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime | Microsoft Security Blog

**PIR:** 1.j

This analysis dissects the underground infrastructure supporting large-scale phishing operations, detailing how threat actors leverage bulletproof hosting, domain generation algorithms, and compromised legitimate services to evade detection. IT defenders can use these insights to enhance threat hunting rules, improve DNS sinkholing strategies, and identify early indicators of compromise across their networks.

Source: https://www.microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime/

## Tracking BigBear 2.0 Evilginx2 Phishing Campaign | CloudSEK

**PIR:** 1.a

CloudSEK tracks the BigBear 2.0 campaign, which weaponizes Evilginx2 to perform man-in-the-middle phishing attacks against major cloud services. The threat actor captures session cookies and bypasses MFA by proxying authentication traffic. Security teams should monitor for suspicious reverse proxy connections, enforce certificate pinning where possible, and implement continuous session validation to mitigate token theft.

Source: https://www.cloudsek.com/blog/tracking-bigbear-2-0-evilginx2-phishing-campaign

## Hostile Harbor Phishing Kit: Scripted Account Takeover | Huntress

**PIR:** 1.e

Huntress details the Hostile Harbor phishing kit, a sophisticated toolchain designed for automated account takeover. The kit features dynamic form generation, session hijacking capabilities, and evasion techniques targeting modern email security gateways. Infrastructure teams should update web proxy filters, deploy behavioral analytics for login anomalies, and patch known vulnerabilities exploited by the kit.

Source: https://www.huntress.com/blog/hostile-harbor-phishing-kit

## Inside an AI‑enabled device code phishing campaign

**PIR:** 1.g

This investigation reveals how threat actors integrate generative AI to craft highly convincing device code phishing lures and automate victim targeting. The campaign dynamically adapts messaging based on victim profiles, increasing success rates. Defenders should enhance AI-driven email classification, monitor for rapid credential validation attempts, and train staff to recognize AI-generated social engineering tactics.

Source: https://microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign-april-2026

## Gophish at Global Scale: Tracing a Multi-Continent Phishing Campaign - Censys

**PIR:** 1.a

Censys researchers map a sprawling Gophish-based credential harvesting operation spanning multiple continents. By analyzing certificate transparency logs and network telemetry, the report reveals shared infrastructure patterns and deployment timelines. Defenders can leverage these IOCs to block malicious endpoints, refine email filtering rules, and detect unauthorized Gophish instances within their own environments.

Source: https://censys.com/blog/gophish-at-global-scale-tracing-a-multi-continent-phishing-campaign/

