# DPI / LinkedIn daily shortlist

- **Generated (UTC):** 2027-01-02 01:25:14Z
- **Reports folder:** `/root/cyber-threat-observatory/reports/2026-12-31`
- **Included count:** 13

Sorted by **dpi_rank** (desc), then **CVE ID**.

| dpi_rank | Tier | CVE | Why DPI | LinkedIn hook |
|----------|------|-----|---------|----------------|
| 5 | 2 | CVE-2026-162896 | Critical authentication bypass in OAuth2 Proxy, a foundational SSO/IdAM component widely used for digital identity and citizen-facing service access. | A critical path-canonicalization flaw in OAuth2 Proxy allows unauthenticated bypass of SSO controls when skip-auth exemptions are used. Digital identity teams should prioritize patching to v7.15.5 and audit edge proxy routing rules to protect citizen and enterprise access layers. |
| 5 | 2 | CVE-2026-52352 | Stored XSS in Casdoor IAM/SSO platform enables admin takeover and IdP compromise, directly impacting the Digital Identity sector. | A stored XSS flaw in Casdoor (CVE-2026-52352) lets authenticated users escalate to admin via malicious SVG uploads, threatening the integrity of public-facing identity providers. Patch to v3.128.0 or restrict file uploads to protect your IAM infrastructure. |
| 4 | 2 | CVE-2022-51038 | Critical authentication bypass in enterprise e-commerce platform impacting payment processing and financial transaction data (Finance sector). | Hard-coded JWT keys in default e-commerce deployments can lead to full admin takeover and payment flow manipulation. Organizations relying on Virto Commerce should patch immediately to protect financial data and transaction integrity. |
| 4 | 2 | CVE-2026-162875 | Breaks non-repudiation and cryptographic trust in e-signature workflows, directly impacting digital identity verification for legal, financial, and government document exchanges. | Unauthenticated attackers can forge PKCS#7 signatures and overwrite legally binding documents in OpenSign, breaking non-repudiation guarantees critical to digital identity and regulated sector workflows. Restrict API access or apply manual guards until patched. |
| 4 | 2 | CVE-2026-162897 | Impacts foundational reverse proxy authentication flows widely deployed across government, finance, and healthcare digital services, enabling authenticated user impersonation via header retention. | HAProxy's widely used auth-request module contains a header-retention flaw that can bypass authentication checks in public-facing deployments. Agencies and regulated enterprises relying on reverse proxies for secure access should audit header-copy configurations and apply the patch immediately. |
| 4 | 2 | CVE-2026-162918 | Core government platform for Indonesian village administrations managing citizen records and digital identity credentials, exposed to RCE/SQLi in misconfigured deployments. | Misconfigured test endpoints in OpenSID expose Indonesian village portals to unauthenticated RCE and citizen data theft. Ensuring production environment settings and patching is critical for protecting local government digital infrastructure. |
| 4 | 2 | CVE-2026-162947 | Healthcare sector: internet-facing clinic queue management system with unauthenticated admin account creation risking patient data breach. | Unauthenticated admin takeover in a public-facing clinic queue system highlights the risks of deploying unvetted, internet-exposed healthcare tools without strict access controls. |
| 4 | 2 | CVE-2026-162948 | Healthcare sector relevance: unauthenticated JWT authentication bypass in a public-facing hospital patient queue system exposes clinical workflow data and patient privacy. | A hard-coded JWT secret in a hospital queue management system allows attackers to forge admin tokens and access patient records without credentials. Healthcare IT teams should audit default deployments and rotate cryptographic keys immediately. |
| 4 | 2 | CVE-2026-163527 | Unauthenticated access to a medical imaging AI platform threatens patient data confidentiality and clinical workflow integrity in healthcare environments. | Healthcare AI pipelines face a critical default configuration flaw in MONAI Label, allowing unauthenticated access to sensitive medical imaging data. Patching and network segmentation are essential to protect patient confidentiality and diagnostic integrity. |
| 4 | 2 | CVE-2026-163532 | Healthcare sector: unauthenticated exfiltration of sensitive clinical imaging datasets and patient metadata in hospital AI/ML platforms, impacting HIPAA/GDPR compliance. | Hospitals deploying AI/ML for medical imaging should patch MONAI Label immediately. A missing auth check allows trivial, unauthenticated download of sensitive clinical datasets, posing direct HIPAA/GDPR risks for healthcare digital infrastructure. |
| 3 | 2 | CVE-2026-162759 | Unauthenticated SQLi in an open-source payroll system exposes employee salaries, bank accounts, and PII, directly impacting Finance sector data integrity and compliance. | Payroll systems handling salaries and bank details are prime targets for data breaches. This TIER 2 SQLi in a widely referenced open-source payroll app shows how easily internal financial data can be dumped without authentication—reminding Finance and HR tech teams to enforce network segmentation and parameterized queries. |
| 3 | 2 | CVE-2026-162866 | TIER 2 remote DoS in HoosatNetwork HTND cryptocurrency node impacts decentralized financial infrastructure and transaction settlement availability (Finance sector). | Cryptocurrency nodes are financial infrastructure too. CVE-2026-162866 allows unauthenticated attackers to crash HTND nodes with a single malformed block, highlighting the fragility of decentralized finance P2P networks—patch to v2.18.3+. |
| 3 | 2 | CVE-2026-52351 | TIER 2 SQLi in ILIAS LMS enables admin session takeover; widely deployed in government citizen training and public education infrastructure. | Public sector training platforms face a critical SQL injection risk in ILIAS LMS. Authenticated low-privilege users can escalate to full admin control, threatening citizen data and institutional integrity. Patch or restrict MyStaff module access immediately. |

## Skipped without LLM (TIER 3/4 heuristic)

- `TIER_3_CVE-2025-71508.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-128800.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-128801.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-128803.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-128804.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-128805.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-128806.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-128809.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130643.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-132120.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-139824.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-146619.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147689.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154266.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162755.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162806.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162808.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162809.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162817.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162818.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162819.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162821.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162826.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162827.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162831.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162833.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162834.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162836.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162838.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162839.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162872.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162873.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162881.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162888.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162891.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162899.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162908.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162910.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162913.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163044.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163454.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163467.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163475.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163477.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163486.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163487.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163493.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163503.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163513.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163518.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163521.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163531.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163563.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163626.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163632.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163633.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163637.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163645.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163647.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163648.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163649.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163652.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163686.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163694.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163699.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163708.md` — heuristic TIER 3/4
