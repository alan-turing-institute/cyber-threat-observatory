# Daily phishing and identity campaigns

- **Report date:** 2026-12-07
- **Sources:** ketch OSINT (3 queries)

## The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime | Microsoft Security Blog

**PIR:** 1.f.1

Microsoft researchers dissect the underground infrastructure powering global phishing campaigns, revealing how threat actors leverage cloud services, domain generation algorithms, and bulletproof hosting to evade takedowns. Defenders can use these insights to enhance DNS filtering, monitor suspicious registration patterns, and implement proactive infrastructure blocking strategies.

Source: https://www.microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime/

## Tracking BigBear 2.0 Evilginx2 Phishing Campaign | CloudSEK

**PIR:** 1.g.3

CloudSEK tracks the BigBear 2.0 campaign utilizing Evilginx2 to bypass multi-factor authentication via reverse proxy techniques. The analysis details session cookie theft, infrastructure pivoting, and detection signatures. Infrastructure teams should prioritize proxy-aware WAF rules, monitor for anomalous TLS handshakes, and enforce certificate pinning where feasible.

Source: https://www.cloudsek.com/blog/tracking-bigbear-2-0-evilginx2-phishing-campaign

## Unmasking EvilTokens: Getting to the root of device code phishing | Microsoft Security Blog

**PIR:** 1.d.2

Microsoft Security researchers expose EvilTokens, a sophisticated toolkit exploiting Microsoft’s Device Authorization Grant flow. Attackers trick users into entering codes that grant full account access without passwords. Defenders must restrict OAuth consent policies, monitor for unusual device code approvals, and implement conditional access rules to block risky authentication flows.

Source: https://www.microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing/

## Device Code Phishing is an Evolution in Identity Takeover

**PIR:** 1.h.1

Proofpoint highlights the rapid proliferation of device code phishing driven by publicly available toolkits and phishing-as-a-service models. The campaign bypasses traditional credential harvesting by leveraging OAuth flows for persistent access. IT defenders should audit third-party app permissions, deploy user training focused on code-entry prompts, and enforce strict conditional access policies.

Source: https://www.proofpoint.com/us/blog/threat-insight/device-code-phishing-evolution-identity-takeover

## Inside an AI‑enabled device code phishing campaign

**PIR:** 1.e.1

Microsoft details a campaign combining AI-generated lures with automated device code phishing to scale account compromises. Threat actors use machine learning to craft highly personalized emails and dynamically generate authentication codes. Defenders must enhance email filtering with AI-detection models, monitor for rapid sequential code approvals, and restrict device code flows to trusted networks.

Source: https://www.microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign-april-2026/

## The Infrastructure Behind Phishing | Zerot Security Research

**PIR:** 1.f.2

Zerot Security Research maps the technical architecture supporting modern phishing operations, including fast-flux DNS, compromised legitimate sites, and cloud-based hosting. The report provides actionable IOCs and architectural patterns for SOC teams to integrate into threat intelligence feeds, enhancing early detection and automated takedown workflows.

Source: https://research.zerot-security.com/the-infrastructure-behind-phishing/

## Microsoft 365 Device Code Phishing Campaign Bypasses Password Theft ...

**PIR:** 1.d.2

ReversingLabs documents an active campaign exploiting Microsoft 365’s Device Authorization Grant to bypass password theft entirely. Using realistic business lures and polished kits, attackers achieve near-invisible account takeovers. Infrastructure teams should disable unnecessary OAuth grants, implement continuous access evaluation, and deploy behavioral analytics to detect anomalous authentication patterns.

Source: https://cybersecuritynews.com/microsoft-365-device-code-phishing-campaign/

## Device Code Phishing Hits 340+ Microsoft 365 Orgs Across Five Countries ...

**PIR:** 1.j.3

The Hacker News reports widespread device code phishing targeting over 340 Microsoft 365 organizations across five countries. By abusing OAuth flows, attackers hijack persistent tokens for long-term access. Defenders must prioritize token lifecycle management, enforce short-lived access tokens, and integrate identity threat detection platforms to flag suspicious OAuth consent events.

Source: https://thehackernews.com/2026/03/device-code-phishing-hits-340-microsoft.html

