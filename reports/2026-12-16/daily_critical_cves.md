# DPI / LinkedIn daily shortlist

- **Generated (UTC):** 2026-12-17 16:05:21Z
- **Reports folder:** `/root/cyber-threat-observatory/reports/2026-12-16`
- **Included count:** 19

Sorted by **dpi_rank** (desc), then **CVE ID**.

| dpi_rank | Tier | CVE | Why DPI | LinkedIn hook |
|----------|------|-----|---------|----------------|
| 5 | 2 | CVE-2026-125644 | Authentication bypass in widely deployed enterprise file transfer platform directly impacts Healthcare, Finance, and Government data exchange workflows. | Progress MOVEit Transfer's authentication flaw (CVE-2026-125644) threatens secure file sharing across healthcare, finance, and government sectors. Patching and strict account controls are critical to protect regulated data exchanges. |
| 5 | 2 | CVE-2026-125645 | Authentication bypass in internet-facing MOVEit Transfer MFT platforms directly threatens regulated data pipelines in Healthcare, Finance, and Government sectors. | Unauthenticated access to enterprise file transfer portals is a critical risk for regulated sectors. This TIER 2 vulnerability in Progress MOVEit Transfer highlights why DNS validation and network segmentation remain vital for protecting healthcare, financial, and government data pipelines. |
| 5 | 2 | CVE-2026-125648 | Unauthenticated remote flaw in Progress MOVEit Transfer, a critical MFT platform widely deployed in Finance and Government for secure data exchange. | CVE-2026-125648 exposes a high-severity input validation flaw in Progress MOVEit Transfer, impacting unauthenticated remote access. With widespread adoption in Finance and Government sectors for secure file transfers, this TIER 2 vulnerability demands immediate patching to protect sensitive citizen and transaction data. |
| 5 | 2 | CVE-2026-131525 | Authentication bypass in widely deployed Cisco SSL VPN gateways circumvents identity verification and MFA, directly impacting Digital Identity and General Infrastructure across Government, Finance, and Healthcare sectors. | Remote access gateways are the front door to critical infrastructure. This Cisco SSL VPN flaw lets attackers bypass login and MFA entirely by exploiting a stale session handle—highlighting why authentication state management is a core DPI security priority. |
| 5 | 2 | CVE-2026-137554 | Critical unauthenticated bypass in Red Hat 389 Directory Server compromises core LDAP and certificate trust infrastructure, directly impacting Digital Identity and access management fabrics. | A critical TIER 2 flaw in Red Hat 389 Directory Server allows unauthenticated attackers to manipulate certificate trust stores and bypass authentication entirely. With no configuration workarounds available, patching is essential to protect the identity infrastructure underpinning regulated and public digital services. |
| 5 | 2 | CVE-2026-147604 | Core OAuth/OIDC provider vulnerability enabling authentication bypass, directly impacting Digital Identity infrastructure and public-facing identity services. | A cache flaw in the Boruta OAuth/OIDC provider allows attackers to swap authorization codes for access tokens, bypassing authentication. Identity teams should patch immediately to protect public-facing login flows. |
| 4 | 2 | CVE-2026-125643 | TIER 2 improper certificate validation in Progress MOVEit Transfer, an internet-facing enterprise file transfer platform explicitly deployed across Healthcare, Finance, and Government for secure data exchange. | Internet-facing file transfer platforms like MOVEit serve as critical data bridges for regulated sectors. This TIER 2 TLS validation flaw underscores the need to rigorously enforce certificate trust boundaries in public-facing digital infrastructure. |
| 4 | 2 | CVE-2026-131524 | General infrastructure: foundational Cisco firewall/VPN appliances securing perimeter access, with active exploitation impacting regulated and public-sector deployments. | Actively exploited, CISA-listed RCE in Cisco ASA/FTD firewalls demands immediate patching. As foundational perimeter infrastructure, this vulnerability directly threatens remote access and network security for government, financial, and healthcare deployments. |
| 4 | 2 | CVE-2026-149632 | Directly impacts Digital Identity infrastructure by bypassing authentication and session management in widely deployed web frameworks used for public and regulated services. | A TIER 2 flaw in Symfony’s remember-me mechanism could let attackers escalate privileges across shared authentication zones. For DPI and regulated sectors relying on framework-based identity portals, patching and isolating token providers is critical to prevent cross-firewall session hijacking. |
| 4 | 2 | CVE-2026-151293 | TIER 2 info disclosure in MediaWiki OAuth extension impacts Digital Identity and Government/regulated sectors relying on private wikis for internal knowledge management. | Private wikis in government and regulated sectors are exposed to unauthenticated data leaks via a flawed OAuth extension. Patch MediaWiki instances or disable unused OAuth modules to protect sensitive internal documentation. |
| 4 | 2 | CVE-2026-151754 | Critical email security gateway vulnerability impacting foundational communications infrastructure widely deployed across government, finance, and healthcare sectors. | Barracuda ESG appliances face active exploitation via an unauthenticated command injection flaw. While the admin interface isn't internet-facing by default, government and enterprise email gateways must enforce strict network segmentation and patch immediately to protect foundational communications infrastructure. |
| 4 | 2 | CVE-2026-154389 | Finance sector relevance: nopCommerce is a widely deployed e-commerce engine processing payments and customer financial data, making privilege escalation a direct threat to merchant transaction integrity and financial data security. | E-commerce platforms are the backbone of digital commerce, but a single misconfigured staff role can lead to full admin takeover. CVE-2026-154389 highlights how authorization flaws in payment-processing systems can compromise transaction integrity and customer financial data—reminding merchants to enforce least-privilege access and patch promptly. |
| 3 | 2 | CVE-2026-125639 | General enterprise file transfer infrastructure explicitly noted for deployment in Finance and Government environments for secure external document exchange. | Unauthenticated input validation flaw in Progress MOVEit Transfer (TIER 2) poses a direct risk to internet-facing file gateways widely used by finance and government sectors for secure external data exchange. Patching and WAF hardening are critical before exploitation scales. |
| 3 | 2 | CVE-2026-125646 | General infrastructure file transfer platform widely deployed across Healthcare, Finance, and Government sectors; authentication bypass risks regulated data exchange. | Progress MOVEit Transfer remains a critical backbone for regulated data exchange. This TIER 2 authentication bypass underscores why MFA and strict RBAC are non-negotiable for internet-facing enterprise file transfer services in public and financial sectors. |
| 3 | 2 | CVE-2026-140986 | Critical HTTP/2 desync in foundational Java middleware enables session hijacking and auth bypass, directly impacting enterprise and public-sector application server deployments. | A ready-to-exploit HTTP/2 HPACK desync in Eclipse GlassFish/Grizzly allows session hijacking and authentication bypass in reverse-proxy architectures. Public-sector and enterprise teams using this Java middleware must patch to 5.0.4+ or disable upstream HTTP/2 to protect citizen and business-facing services. |
| 3 | 2 | CVE-2026-153344 | Unauthenticated authentication bypass in a public-facing Hospital Management System, directly impacting healthcare data access and patient record security. | Healthcare systems face constant scrutiny over patient data security. This TIER 2 vulnerability in a widely referenced Hospital Management System allows unauthenticated remote access, highlighting the critical need for strict authentication controls and network segmentation in clinical environments. |
| 3 | 2 | CVE-2026-154030 | Foundational Java HTTP/2 framework (Grizzly/GlassFish) powers public-facing API gateways and enterprise web services across regulated sectors. | Unauthenticated HTTP/2 DoS in Eclipse Grizzly threatens Java-based public services. Patch to 5.0.4 or disable HTTP/2 to protect citizen-facing and enterprise APIs from trivial CPU exhaustion attacks. |
| 3 | 2 | CVE-2026-77712 | Foundational Java HTTP/2 framework underpinning public-facing enterprise APIs and regulated sector services; unauthenticated DoS threatens service availability. | A Tier 2 vulnerability in Eclipse Grizzly exposes a silent DoS risk for public-facing Java APIs. Unauthenticated attackers can poison HTTP/2 worker threads, forcing service restarts—critical for enterprises and regulated platforms relying on stable web infrastructure. |
| 2 | 2 | CVE-2026-135192 | TIER 2 session fixation in Apache Wicket, a foundational Java web framework affecting authentication flows in public-facing enterprise and civic web applications. | CVE-2026-135192 exposes a session fixation flaw in Apache Wicket that can lead to account takeover if session IDs aren't renewed post-auth. Developers maintaining public-facing or regulated web portals should patch to 10.13.0/11.1.0 and audit signIn() implementations. |

## Skipped without LLM (TIER 3/4 heuristic)

- `TIER_3_CVE-2026-104654.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122034.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122035.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122036.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125641.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125647.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125649.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-126056.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-135892.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142108.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145678.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145679.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145680.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145681.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145682.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145683.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145684.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145686.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149606.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149609.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149611.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149633.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149635.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149637.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149653.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149654.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151446.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151698.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151723.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151726.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151744.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151802.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152186.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152723.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152981.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152982.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154029.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154124.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154156.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154164.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154165.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154227.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154329.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154368.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154377.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154385.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154388.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154399.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154428.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154433.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154484.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154632.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154639.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-67136.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-73690.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-73691.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-85466.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-86569.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-88821.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-95505.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-95506.md` — heuristic TIER 3/4
