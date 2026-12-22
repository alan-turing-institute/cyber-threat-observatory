# Daily phishing and identity campaigns

- **Report date:** 2026-12-21
- **Sources:** ketch OSINT (3 queries)

## M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrations | Huntress

**PIR:** 1.j.3

Huntress researchers detail a sophisticated phishing campaign exploiting Microsoft 365 device code flows to register hundreds of rogue Entra ID applications. Attackers bypass traditional MFA by tricking users into authorizing malicious apps, granting persistent access to tenant resources. The report outlines detection strategies, including monitoring for unusual app registrations and anomalous consent grants, providing actionable guidance for identity defenders.

Source: https://www.huntress.com/blog/device-code-phishing-m365-registrations

## Unmasking EvilTokens: Getting to the root of device code phishing | Microsoft Security Blog

**PIR:** 1.j.3

This deep dive exposes EvilTokens, a malicious toolkit automating device code phishing at scale. Researchers trace the toolkit’s development, demonstrating how it harvests valid OAuth tokens to bypass MFA and establish persistent backdoors. The post provides forensic artifacts, network indicators, and mitigation steps for securing Azure AD consent workflows against automated token theft.

Source: https://www.microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing/

## Inside an AI‑enabled device code phishing campaign | Microsoft Security Blog

**PIR:** 1.j.3

Microsoft Security researchers analyze a novel phishing operation leveraging generative AI to craft highly personalized device code prompts. The campaign dynamically adapts messaging to target specific roles, significantly increasing click-through rates. The article breaks down the AI infrastructure behind the attacks, highlights telemetry indicators, and recommends enhanced conditional access policies to mitigate identity compromise.

Source: https://www.microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign-april-2026/

## 500+ Org Phishing Campaign: Critical Infrastructure Risk | Satyam ...

**PIR:** 1.a

An extensive analysis of a coordinated phishing campaign targeting over 500 organizations across critical infrastructure sectors. The report details OSINT-driven reconnaissance, supply chain pivoting techniques, and tailored lures designed to bypass sector-specific security controls. Infrastructure defenders gain insights into threat actor TTPs, recommended network segmentation strategies, and incident response playbooks for large-scale phishing events.

Source: https://www.satyamrastogi.com/blog/500-org-phishing-campaign-supply-chain-critical-infrastructure-2026/

## Talos: Attackers Refine Phishing Playbook To Target Critical Infrastructure

**PIR:** 1.a

Cisco Talos reports a surge in sophisticated phishing campaigns specifically engineered to compromise healthcare, local government, and critical infrastructure networks. Attackers increasingly abuse trusted cloud services and legitimate SaaS platforms to evade detection. The article outlines emerging evasion techniques, provides actionable detection rules, and emphasizes the need for zero-trust identity architectures to protect high-value sectors.

Source: https://securityledger.com/2026/07/talos-attackers-refine-phishing-playbook-to-target-critical-infrastructure/

## Device Code Phishing is an Evolution in Identity Takeover | Proofpoint US

**PIR:** 1.j.3

Proofpoint examines how device code phishing has matured from a niche tactic into a primary vector for enterprise identity takeover. The analysis covers attacker infrastructure, consent phishing mechanics, and the limitations of legacy email security controls. Defenders are advised to implement app consent governance, restrict third-party integrations, and deploy user training focused on authorization prompts.

Source: https://www.proofpoint.com/us/blog/threat-insight/device-code-phishing-evolution-identity-takeover

