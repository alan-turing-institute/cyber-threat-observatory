# Daily phishing and identity campaigns

- **Report date:** 2026-12-22
- **Sources:** ketch OSINT (3 queries)

## Inside an AI‑enabled device code phishing campaign

**PIR:** 1.c

This analysis details a sophisticated campaign combining AI-generated lures with automated device code authentication flows. Attackers bypass traditional MFA by prompting users to approve legitimate-looking device codes, granting persistent access. Defenders should monitor Entra ID audit logs for unusual device registrations, enforce number matching for consent prompts, and implement AI-driven email filtering to catch dynamically generated phishing content.

Source: https://microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign

## Unmasking EvilTokens: Getting to the root of device code phishing

**PIR:** 1.c

Researchers expose EvilTokens, a criminal toolkit automating device code phishing and token theft. The report breaks down the attack chain from initial lure delivery to OAuth token extraction and lateral movement. IT infrastructure teams can mitigate this threat by restricting app consent policies, monitoring for suspicious OAuth grant events, and deploying identity protection rules to auto-remediate compromised sessions.

Source: https://microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing

## The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime

**PIR:** 1.e

This report dissects the rapidly evolving infrastructure behind modern phishing operations, revealing how threat actors leverage cloud services, bulletproof hosting, and automated domain generation to evade detection. IT defenders gain actionable insights into tracking infrastructure footprints, identifying shared hosting patterns, and implementing proactive DNS and proxy filtering strategies to disrupt campaigns before they reach endpoints.

Source: https://microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime

## M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID ...

**PIR:** 1.c

Huntress details a campaign where device code phishing directly results in rogue Entra ID device registrations. Attackers exploit legitimate authentication to register malicious endpoints, bypassing traditional device compliance checks. Defenders must correlate Defender alerts with Entra audit logs, enforce device registration restrictions, and implement automated playbooks to quarantine suspicious devices and revoke associated tokens immediately.

Source: https://www.huntress.com/blog/device-code-phishing-m365-registrations

## Device Code Phishing is an Evolution in Identity Takeover

**PIR:** 1.c

Proofpoint examines the rapid proliferation of device code phishing, driven by publicly available toolkits and phishing-as-a-service models. The article outlines how attackers scale identity takeover by exploiting legitimate authentication flows. Defenders are urged to implement strict conditional access controls, educate users on verifying device code prompts, and integrate threat intelligence feeds to block emerging PhaaS infrastructure.

Source: https://www.proofpoint.com/us/blog/threat-insight/device-code-phishing-evolution-identity-takeover

## High volume phishing campaign uses Microsoft 365 outage lures to target multiple industry sectors

**PIR:** 1.a

Threat actors exploit widespread Microsoft 365 service disruptions to launch a high-volume phishing wave targeting healthcare, finance, and government sectors. The campaign uses urgent outage notifications to drive credential harvesting. Infrastructure defenders are advised to monitor for spoofed sender domains, analyze URL shortening services, and deploy conditional access policies to mitigate rapid credential compromise during service incidents.

Source: https://microsoft.com/en-us/security/blog/2026/11/16/high-volume-phishing-campaign-uses-microsoft-365-outage-lures-target-multiple-industry-sectors-2

## Storm-2372 conducts device code phishing campaign

**PIR:** 1.c

Microsoft tracks Storm-2372, a threat actor leveraging device code phishing to compromise enterprise accounts. The campaign mimics popular messaging platforms to trick users into entering authentication codes. Infrastructure defenders should analyze email headers for spoofed messaging domains, monitor for anomalous login geographies, and enforce multi-factor authentication policies that require number matching to prevent silent approvals.

Source: https://www.microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign/

## Gophish at Global Scale: Tracing a Multi-Continent Phishing Campaign

**PIR:** 1.a

Researchers map a widespread campaign utilizing the open-source Gophish framework across multiple continents. The analysis highlights common deployment misconfigurations, certificate patterns, and network indicators that security teams can leverage for threat hunting. Defenders learn how to detect Gophish instances via passive DNS, monitor for default administrative endpoints, and block associated infrastructure at the network perimeter.

Source: https://censys.com/blog/gophish-at-global-scale-tracing-a-multi-continent-phishing-campaign

