# Daily phishing and identity campaigns

- **Report date:** 2026-12-02
- **Sources:** ketch OSINT (3 queries)

## Unmasking EvilTokens: Getting to the root of device code phishing | Microsoft Security Blog

**PIR:** 1.d

This analysis exposes EvilTokens, a sophisticated campaign exploiting device code authentication flows to bypass traditional MFA. Attackers trick users into entering codes on malicious portals, silently registering rogue devices in Entra ID. The article details detection signatures, telemetry indicators, and mitigation steps for securing device code endpoints and monitoring unauthorized device registrations.

Source: https://www.microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing/

## Advanced Persistent Threat Activity Targeting Energy and Other Critical Infrastructure Sectors | CISA

**PIR:** 1.b

CISA details a long-running APT campaign using spear-phishing to infiltrate energy and critical infrastructure networks. The threat actors employ government lookalike domains, remote template injection, and living-off-the-land techniques to establish persistence. Infrastructure defenders gain actionable IOCs, network segmentation recommendations, and monitoring strategies to protect OT/IT convergence points from targeted phishing intrusions.

Source: https://cisa.gov/news-events/alerts/2017/10/20/advanced-persistent-threat-activity-targeting-energy-and-other-critical-infrastructure-sectors

## Device-code phishing campaign plants rogue devices in 305 Entra tenants

**PIR:** 1.d

A widespread device-code phishing operation successfully registered hundreds of rogue devices across Entra ID tenants. The campaign leverages social engineering to trick employees into authenticating malicious endpoints, granting attackers persistent access. The article highlights detection queries for unauthorized device onboarding, conditional access policy hardening, and incident response playbooks for compromised tenant environments.

Source: https://bleepingcomputer.com/news/security/device-code-phishing-campaign-plants-rogue-devices-in-305-entra-tenants

## The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime | Microsoft Security Blog

**PIR:** 1.c

Microsoft researchers dissect the sprawling infrastructure ecosystem fueling global phishing operations. The report maps out how threat actors leverage compromised cloud services, bulletproof hosting, and dynamic DNS to rapidly deploy and rotate phishing domains. Defenders gain actionable insights into tracking infrastructure footprints, identifying shared hosting patterns, and implementing proactive takedown strategies to disrupt campaigns before they scale.

Source: https://www.microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime/

## Inside an AI‑enabled device code phishing campaign

**PIR:** 1.e

This report dissects a novel campaign combining generative AI with device code phishing to automate victim targeting and credential harvesting. Attackers use AI to craft highly personalized lures and dynamically adjust phishing pages based on user behavior. Defenders receive guidance on detecting AI-generated content, monitoring for rapid device code abuse, and deploying behavioral analytics to block automated phishing flows.

Source: https://microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign-april-2026

## Tracking BigBear 2.0 Evilginx2 Phishing Campaign | CloudSEK

**PIR:** 1.f

CloudSEK tracks the BigBear 2.0 campaign utilizing Evilginx2 reverse proxy technology to harvest session cookies and bypass MFA. The report outlines the campaign’s infrastructure, target sectors, and evasion techniques. Infrastructure defenders learn how to detect reverse proxy indicators, monitor for anomalous TLS handshakes, and implement browser isolation controls to neutralize proxy-based credential theft.

Source: https://www.cloudsek.com/blog/tracking-bigbear-2-0-evilginx2-phishing-campaign

## The risks of device code authentication for AI coding agents

**PIR:** 1.e

Microsoft security experts examine how AI coding agents and automated workflows are increasingly targeted via device code authentication prompts. Attackers exploit developer environments to silently capture tokens, leading to supply chain and repository compromises. The guide provides infrastructure teams with strategies to secure CI/CD pipelines, restrict device code scopes, and monitor AI agent authentication patterns.

Source: https://microsoft.com/en-us/security/blog/2026/11/17/the-risks-of-device-code-authentication-for-ai-coding-agents

## The Infrastructure Behind Phishing | Zerot Security Research

**PIR:** 1.c

Zerot Security provides a deep dive into the technical architecture supporting modern phishing campaigns. Researchers analyze certificate transparency logs, ASN relationships, and hosting provider abuse patterns to reveal how attackers maintain persistent infrastructure. The findings offer defenders practical frameworks for infrastructure mapping, threat hunting, and automated blocking of emerging phishing networks.

Source: https://research.zerot-security.com/the-infrastructure-behind-phishing/

