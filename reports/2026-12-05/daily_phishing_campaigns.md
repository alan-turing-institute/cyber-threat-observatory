# Daily phishing and identity campaigns

- **Report date:** 2026-12-05
- **Sources:** ketch OSINT (3 queries)

## The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime

**PIR:** 1.j

This report dissects the underground infrastructure ecosystem enabling large-scale phishing operations. It details how threat actors provision domains, configure mail servers, and rotate hosting providers to evade takedowns. Infrastructure defenders will find actionable indicators of compromise, architectural breakdowns of phishing-as-a-service platforms, and mitigation strategies for detecting and disrupting these hidden networks at the DNS and network layers.

Source: https://microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem

## Joint advisory: state-sponsored spear-phishing campaigns targeting ...

**PIR:** 1.a

A Five Eyes joint advisory warns of state-sponsored spear-phishing campaigns actively targeting critical national infrastructure sectors including energy, transport, and water. The report outlines attacker TTPs, targeted roles, and malicious payload delivery methods. Infrastructure operators are advised to implement enhanced email filtering, monitor for lateral movement indicators, and validate third-party access requests to mitigate persistent espionage threats.

Source: https://suvat.uk/blog/five-eyes-advisory.html

## Unmasking EvilTokens: Getting to the root of device code phishing

**PIR:** 1.i

Researchers expose EvilTokens, a sophisticated campaign exploiting Microsoft device code authentication flows. The attack tricks users into entering verification codes on malicious sites, granting attackers full tenant access. The article provides technical analysis of the OAuth abuse vector, detection rules for anomalous device registrations, and hardening recommendations for identity administrators managing Entra ID environments.

Source: https://microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing?trk=article-ssr-frontend-pulse_little-text-block

## M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrations

**PIR:** 1.i

Huntress details a widespread campaign leveraging device code phishing to register hundreds of rogue devices across Entra ID tenants. The analysis covers the initial compromise vector, post-exploitation persistence techniques, and the impact on cloud identity governance. Defenders gain practical guidance on auditing device compliance, revoking unauthorized registrations, and configuring conditional access policies to block malicious OAuth flows.

Source: https://huntress.com/blog/device-code-phishing-m365-registrations

## 500+ Org Phishing Campaign: Critical Infrastructure Risk | Satyam ...

**PIR:** 1.g

This analysis examines a coordinated phishing operation impacting over 500 organizations across aviation, energy, and logistics sectors. The campaign utilizes supply-chain-adjacent lures and credential harvesting portals to infiltrate critical infrastructure networks. The report provides threat intelligence on attacker infrastructure, email header analysis, and defensive playbooks for monitoring cross-organizational data exfiltration and compromised service accounts.

Source: https://www.satyamrastogi.com/blog/500-org-phishing-campaign-supply-chain-critical-infrastructure-2026/

## The risks of device code authentication for AI coding agents

**PIR:** 1.h

As AI coding agents gain enterprise adoption, this article highlights emerging risks tied to device code authentication workflows. Threat actors are exploiting automated agent prompts to harvest verification codes, bypassing traditional user-centric security controls. Infrastructure teams are advised to implement agent-specific identity boundaries, restrict OAuth scopes, and deploy behavioral monitoring to prevent automated credential theft and unauthorized system access.

Source: https://microsoft.com/en-us/security/blog/2026/11/17/the-risks-of-device-code-authentication-for-ai-coding-agents

## Inside an AI‑enabled device code phishing campaign

**PIR:** 1.h

Microsoft researchers analyze a campaign combining AI-generated content with device code phishing to maximize success rates. The attackers use large language models to craft highly personalized, context-aware prompts that trick users into surrendering verification codes. The report details AI detection signatures, email content analysis, and identity protection strategies to mitigate next-generation, automation-driven credential theft attacks.

Source: https://microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign

## High volume phishing campaign uses Microsoft 365 outage lures to target multiple industry sectors

**PIR:** 1.f

Threat actors are capitalizing on real Microsoft 365 service disruptions to launch high-volume phishing campaigns across multiple industries. The article breaks down the social engineering tactics, fake status page clones, and credential harvesting mechanisms used during outages. Defenders learn how to establish trusted communication fallbacks, validate outage-related requests, and deploy rapid response filters to neutralize time-sensitive phishing lures.

Source: https://microsoft.com/en-us/security/blog/2026/11/16/high-volume-phishing-campaign-uses-microsoft-365-outage-lures-target-multiple-industry-sectors-2

