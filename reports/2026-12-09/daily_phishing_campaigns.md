# Daily phishing and identity campaigns

- **Report date:** 2026-12-09
- **Sources:** ketch OSINT (3 queries)

## Unmasking EvilTokens: Getting to the root of device code phishing | Microsoft Security Blog

**PIR:** 1.j.3

Analyzes the EvilTokens toolkit, which exploits Microsoft’s device code authentication flow to bypass traditional credential harvesting defenses. The report outlines detection signatures, network indicators, and mitigation strategies for securing Entra ID environments against automated token theft and session hijacking.

Source: https://www.microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing/

## The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime | Microsoft Security Blog

**PIR:** 1.d

Explores the underground ecosystem powering global phishing campaigns, detailing how threat actors leverage compromised domains, cloud hosting, and proxy networks to evade detection. Infrastructure defenders can use these insights to enhance DNS filtering, monitor certificate transparency logs, and implement stricter egress controls to disrupt attacker supply chains.

Source: https://www.microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime/

## Inside an AI‑enabled device code phishing campaign

**PIR:** 1.j.3

Investigates a campaign leveraging AI to generate and validate device authentication codes in real time, significantly increasing compromise success rates. Defenders are advised to implement conditional access policies, monitor for anomalous device code requests, and deploy behavioral analytics to detect automated identity theft.

Source: https://www.microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign-april-2026/

## Device-code phishing campaign plants rogue devices in 305 Entra tenants

**PIR:** 1.j.3

Reports on a widespread device code phishing campaign that successfully registered over 400 rogue Windows devices across 305 Entra ID tenants. The article emphasizes the importance of enforcing device compliance policies, auditing registered applications, and implementing zero-trust network access to prevent unauthorized identity persistence.

Source: https://www.bleepingcomputer.com/news/security/device-code-phishing-campaign-plants-rogue-devices-in-305-entra-tenants/

## MadApe: The Code That Opens the Door | Group-IB Blog

**PIR:** 1.j.3

Details the MadApe phishing kit designed to automate device code phishing attacks against Microsoft 365 tenants. The analysis covers the kit’s architecture, deployment patterns, and post-exploitation tactics, providing defenders with actionable IOCs and configuration hardening steps to block rogue OAuth applications.

Source: https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/

## The Infrastructure Behind Phishing | Zerot Security Research

**PIR:** 1.d

Maps the technical foundations of modern phishing operations, including domain generation algorithms, bulletproof hosting providers, and CDN abuse. The research offers infrastructure defenders a framework for proactive threat hunting, sinkholing malicious endpoints, and integrating passive DNS data into security monitoring pipelines.

Source: https://research.zerot-security.com/the-infrastructure-behind-phishing/

## Device Code Phishing is an Evolution in Identity Takeover

**PIR:** 1.j.3

Examines the rapid proliferation of device code phishing as a primary vector for identity takeover. The article highlights the rise of phishing-as-a-service platforms, automated credential validation, and techniques to bypass MFA, offering infrastructure teams guidance on monitoring authentication logs and restricting device registration policies.

Source: https://www.proofpoint.com/us/blog/threat-insight/device-code-phishing-evolution-identity-takeover

## Tracking BigBear 2.0 Evilginx2 Phishing Campaign | CloudSEK

**PIR:** 1.j.3

Tracks the BigBear 2.0 campaign utilizing Evilginx2 to proxy OAuth and SAML authentication flows. The report provides a breakdown of the phishing infrastructure, redirect chains, and session cookie theft mechanisms, enabling security teams to refine web proxy rules and deploy advanced browser isolation controls.

Source: https://www.cloudsek.com/blog/tracking-bigbear-2-0-evilginx2-phishing-campaign

