# Daily phishing and identity campaigns

- **Report date:** 2026-12-08
- **Sources:** ketch OSINT (3 queries)

## High volume phishing campaign uses Microsoft 365 outage lures to target ...

**PIR:** 1.a

Microsoft Threat Intelligence identified a coordinated, high-volume phishing campaign leveraging fake Microsoft 365 service-health notifications. Attackers exploit recent outage anxieties to trick users into credential harvesting sites. IT defenders should monitor for anomalous login attempts, verify service status via official channels, and enforce MFA to mitigate credential theft risks across multi-sector targets.

Source: https://www.microsoft.com/en-us/security/blog/2026/11/16/high-volume-phishing-campaign-uses-microsoft-365-outage-lures-target-multiple-industry-sectors-2/

## M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrations

**PIR:** 1.j.3

Huntress researchers detail a sophisticated device-code phishing operation resulting in hundreds of unauthorized Entra ID device registrations. Attackers bypass traditional MFA by prompting users to authenticate on secondary devices, granting threat actors persistent access. Infrastructure teams must audit registered devices, restrict device registration policies, and monitor for suspicious OAuth consent grants to prevent tenant compromise.

Source: https://huntress.com/blog/device-code-phishing-m365-registrations

## Device-code phishing campaign plants rogue devices in 305 Entra tenants

**PIR:** 1.j.3

Analysis reveals a widespread device-code phishing campaign successfully compromising 305 Microsoft Entra tenants. By tricking users into entering device codes on malicious portals, attackers register rogue devices that maintain persistent access. Defenders should implement conditional access policies blocking unmanaged device registrations, review sign-in logs for device-code flows, and revoke suspicious tokens immediately.

Source: https://bleepingcomputer.com/news/security/device-code-phishing-campaign-plants-rogue-devices-in-305-entra-tenants

## Unmasking EvilTokens: Getting to the root of device code phishing

**PIR:** 1.j.3

Microsoft security researchers dissect the EvilTokens infrastructure, exposing how threat actors automate device-code phishing at scale. The campaign abuses legitimate OAuth flows to harvest long-lived access tokens, enabling lateral movement within cloud environments. IT infrastructure teams are advised to deploy token lifetime restrictions, monitor for anomalous OAuth app activity, and educate users on device-code verification prompts.

Source: https://microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing

## Inside an AI‑enabled device code phishing campaign

**PIR:** 1.m

This report examines an emerging threat where AI-generated landing pages and dynamic content enhance device-code phishing efficacy. Attackers use machine learning to mimic corporate branding and adapt messaging in real-time, increasing click-through rates. Defenders should leverage AI-driven email filtering, enforce strict domain verification, and train staff to recognize AI-crafted social engineering cues targeting identity authentication flows.

Source: https://microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign-april-2026

## Joint advisory: state-sponsored spear-phishing campaigns targeting critical infrastructure - SUVAT

**PIR:** 1.b

A Five Eyes joint advisory warns of state-sponsored spear-phishing operations specifically targeting critical infrastructure sectors. Campaigns utilize highly tailored lures, malicious attachments, and credential harvesting portals to establish initial access. Infrastructure defenders must prioritize email gateway hardening, implement zero-trust network access, and conduct regular threat hunting for indicators of compromise aligned with known APT tactics.

Source: https://suvat.uk/blog/five-eyes-advisory.html

## Foreign Threat Actor Conducting Large-Scale Spearphishing Campaign with RDP Attachments | CISA

**PIR:** 1.b

CISA alerts organizations to a large-scale spearphishing campaign distributing malicious RDP files disguised as legitimate documents. Opening these attachments triggers remote access tool deployment, granting attackers direct infrastructure control. IT teams should block executable and RDP file types in email gateways, disable unnecessary remote desktop services, and monitor for unauthorized outbound connections to known C2 infrastructure.

Source: https://www.cisa.gov/news-events/alerts/2024/10/31/foreign-threat-actor-conducting-large-scale-spearphishing-campaign-rdp-attachments

## Storm-2372 conducts device code phishing campaign

**PIR:** 1.j.3

Microsoft attributes a persistent device-code phishing campaign to the Storm-2372 threat actor group. The campaign targets enterprise users to harvest authentication tokens for long-term espionage and data exfiltration. Defenders should correlate threat intelligence feeds with Entra ID sign-in logs, restrict device code authentication to approved networks, and maintain incident response playbooks for token-based compromise scenarios.

Source: https://microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign

