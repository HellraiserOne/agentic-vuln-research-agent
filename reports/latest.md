# Latest scan
Run at 2026-12-31 09:43 UTC

| Application | Dependencies | Findings | P1 | P2 | P3 | P4 | KEV | Notification |
|---|---|---|---|---|---|---|---|---|
| payments-api | 3 | 8 | 0 | 3 | 5 | 0 | 0 | unchanged |
| customer-portal | 3 | 33 | 0 | 2 | 31 | 0 | 0 | unchanged |
| order-service | 1 | 8 | 3 | 1 | 0 | 4 | 2 | unchanged |

---

## Security risk report: payments-api
**Owner:** HellraiserOne | **Criticality:** critical | **Internet facing:** yes

The payments-api service processes card payments and is internet‑facing, making it a high‑value target. Three vulnerable third‑party libraries (PyYAML 5.3.1, Flask 1.0, Requests 2.19.0) are in use. Each has a known CVE that could allow remote code execution, session hijacking, or credential leakage. Upgrading to the versions specified in the upgrade plan (PyYAML 5.4, Flask 3.1.3, Requests 2.33.0) eliminates the vulnerable code paths and adds further hardening. Additional mitigations include using safe YAML loaders, configuring caching proxies to not store Set‑Cookie headers, avoiding permanent sessions unless needed, and enforcing HTTPS‑only redirects.

| Priority | Score | Vulnerability | Package | CVSS | EPSS | Actively exploited | Fixed in | Fix within |
|---|---|---|---|---|---|---|---|---|
| P2 | 66 | [CVE-2020-14343](https://osv.dev/vulnerability/GHSA-8q59-q68h-6hv4) | pyyaml 5.3.1 | 9.8 | 6% | no | 5.4 | 7 days |
| P2 | 60 | [CVE-2023-30861](https://osv.dev/vulnerability/GHSA-m2qf-hxjv-5gpq) | flask 1.0 | 8.7 | 1% | no | 2.2.5, 2.3.2 | 7 days |
| P2 | 57 | [CVE-2018-18074](https://osv.dev/vulnerability/GHSA-x84v-xcm2-53pg) | requests 2.19.0 | 7.5 | 7% | no | 2.20.0 | 7 days |
| P3 | 50 | [CVE-2023-32681](https://osv.dev/vulnerability/GHSA-j8r2-6x86-q33q) | requests 2.19.0 | 6.1 | 3% | no | 2.31.0 | 30 days |
| P3 | 48 | [CVE-2024-35195](https://osv.dev/vulnerability/GHSA-9wx4-h78v-vm56) | requests 2.19.0 | 5.6 | 0% | no | 2.32.0 | 30 days |
| P3 | 47 | [CVE-2024-47081](https://osv.dev/vulnerability/GHSA-9hjg-9r4m-mvj7) | requests 2.19.0 | 5.3 | 1% | no | 2.32.4 | 30 days |
| P3 | 47 | [CVE-2026-25645](https://osv.dev/vulnerability/GHSA-gc5v-m9x4-r6x2) | requests 2.19.0 | 5.5 | 0% | no | 2.33.0 | 30 days |
| P3 | 42 | [CVE-2026-27205](https://osv.dev/vulnerability/GHSA-68rp-wp8r-4726) | flask 1.0 | 4.3 | 0% | no | 3.1.3 | 30 days |

### Upgrade plan
Calculated from all findings, not only the ones researched.

- pyyaml 5.3.1: upgrade to **5.4** or later
- flask 1.0: upgrade to **3.1.3** or later
- requests 2.19.0: upgrade to **2.33.0** or later

### Agent research notes
**CVE-2020-14343**
- Impact: If the API deserialises untrusted YAML with yaml.full_load() or FullLoader, an attacker can craft malicious YAML that triggers the python/object/new constructor, achieving arbitrary code execution on the server and full compromise of the payments service.
- Remediation: Upgrade PyYAML to version 5.4 (or later) and ensure only safe loaders (yaml.safe_load) are used for any untrusted input.
**CVE-2023-30861**
- Impact: When hosted behind a caching proxy that does not strip cookies and session.permanent=True is set, the proxy may cache a response containing a Set‑Cookie header. Subsequent users could receive another user's session cookie, enabling session hijacking and unauthorized access to payment functions.
- Remediation: Upgrade Flask to version 3.1.3 and configure the front‑end caching proxy to disable caching of responses that set cookies or to strip Set‑Cookie headers. Consider disabling permanent sessions unless required.
**CVE-2018-18074**
- Impact: Requests forwards Authorization headers to an http URL after following an https‑to‑http redirect on the same hostname. An attacker controlling the redirect can capture these credentials via network sniffing, leading to credential disclosure and potential abuse of downstream services.
- Remediation: Upgrade Requests to version 2.33.0 (or any version >= 2.20.0) which stops forwarding credentials over insecure redirects. Verify that the application does not rely on this behavior and validate redirects.

_Analysis mode: AI research agent (openai/gpt-oss-120b). Priorities are calculated by fixed rules. Check AI-written notes against the linked advisory before acting._
_Agent tool calls: get_advisory(CVE-2020-14343), get_advisory(CVE-2023-30861), get_advisory(CVE-2018-18074), submit_assessment()_

---

## Security risk report: customer-portal
**Owner:** HellraiserOne | **Criticality:** high | **Internet facing:** yes

The customer-portal is a high‑criticality, internet‑facing service that handles customer sign‑ins. Three vulnerable dependencies were identified in the top findings: two issues in axios (CVE‑2026‑44492 and CVE‑2026‑44487) and one in lodash (CVE‑2021‑23337). All three have CVSS scores above 5 and could allow an attacker to bypass proxy restrictions or leak proxy credentials, potentially exposing internal services or authentication data. Upgrading the affected packages to the versions specified in the provided upgrade plan eliminates these vulnerabilities.

| Priority | Score | Vulnerability | Package | CVSS | EPSS | Actively exploited | Fixed in | Fix within |
|---|---|---|---|---|---|---|---|---|
| P2 | 59 | [CVE-2026-44492](https://osv.dev/vulnerability/GHSA-pjwm-pj3p-43mv) | axios 0.21.0 | 8.6 | 12% | no | 0.32.0, 1.16.0 | 7 days |
| P2 | 57 | [CVE-2021-23337](https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm) | lodash 4.17.15 | 7.2 | 21% | no | 4.17.21 | 7 days |
| P3 | 54 | [CVE-2026-44487](https://osv.dev/vulnerability/GHSA-p92q-9vqr-4j8v) | axios 0.21.0 | 8.2 | 1% | no | 0.32.0, 1.16.0 | 30 days |
| P3 | 54 | [CVE-2026-4800](https://osv.dev/vulnerability/GHSA-r5fr-rjxr-66jc) | lodash 4.17.15 | 8.1 | 3% | no | 4.18.0 | 30 days |
| P3 | 53 | [CVE-2021-3749](https://osv.dev/vulnerability/GHSA-cph5-m8f7-6c5x) | axios 0.21.0 | 7.5 | 9% | no | 0.21.2 | 30 days |
| P3 | 52 | [CVE-2020-8203](https://osv.dev/vulnerability/GHSA-p6mc-m468-83gw) | lodash 4.17.15 | 7.4 | 5% | no | 4.17.19 | 30 days |
| P3 | 52 | [CVE-2025-27152](https://osv.dev/vulnerability/GHSA-jr5f-v2jv-69x6) | axios 0.21.0 | 7.7 | 1% | no | 0.30.0, 1.8.2 | 30 days |
| P3 | 52 | [CVE-2026-44496](https://osv.dev/vulnerability/GHSA-hfxv-24rg-xrqf) | axios 0.21.0 | 7.5 | 5% | no | 0.32.0, 1.16.0 | 30 days |
| P3 | 51 | [CVE-2026-25639](https://osv.dev/vulnerability/GHSA-43fc-jf86-j433) | axios 0.21.0 | 7.5 | 3% | no | 0.30.3, 1.13.5 | 30 days |
| P3 | 51 | [CVE-2026-42039](https://osv.dev/vulnerability/GHSA-62hf-57xw-28j9) | axios 0.21.0 | 7.5 | 1% | no | 0.31.1, 1.15.1 | 30 days |
| P3 | 51 | [CVE-2026-44486](https://osv.dev/vulnerability/GHSA-j5f8-grm9-p9fc) | axios 0.21.0 | 7.5 | 1% | no | 0.32.0, 1.16.0 | 30 days |
| P3 | 50 | [CVE-2026-42033](https://osv.dev/vulnerability/GHSA-pf86-5x62-jrwf) | axios 0.21.0 | 7.4 | 1% | no | 0.31.1, 1.15.1 | 30 days |
| P3 | 50 | [CVE-2026-42035](https://osv.dev/vulnerability/GHSA-6chq-wfr3-2hj9) | axios 0.21.0 | 7.4 | 0% | no | 0.31.1, 1.15.1 | 30 days |
| P3 | 50 | [CVE-2026-42043](https://osv.dev/vulnerability/GHSA-pmwg-cvhr-8vh7) | axios 0.21.0 | 7.2 | 1% | no | 0.31.1, 1.15.1 | 30 days |
| P3 | 49 | [CVE-2025-13465](https://osv.dev/vulnerability/GHSA-xxjr-mmjv-4gpg) | lodash 4.17.15 | 6.9 | 2% | no | 4.17.23 | 30 days |
| P3 | 49 | [CVE-2026-44495](https://osv.dev/vulnerability/GHSA-3g43-6gmg-66jw) | axios 0.21.0 | 7.0 | 1% | no | 0.31.1, 1.15.2 | 30 days |
| P3 | 48 | [CVE-2026-42038](https://osv.dev/vulnerability/GHSA-m7pr-hjqh-92cm) | axios 0.21.0 | 6.8 | 0% | no | 0.31.1, 1.15.1 | 30 days |
| P3 | 47 | [CVE-2023-45857](https://osv.dev/vulnerability/GHSA-wf5p-g6vw-rhxx) | axios 0.21.0 | 6.5 | 1% | no | 0.28.0, 1.6.0 | 30 days |
| P3 | 46 | [CVE-2025-62718](https://osv.dev/vulnerability/GHSA-3p68-rc4w-qgx5) | axios 0.21.0 | 6.3 | 1% | no | 0.31.0, 1.15.0 | 30 days |
| P3 | 46 | [CVE-2026-67316](https://osv.dev/vulnerability/GHSA-mmx7-hfxf-jppx) | axios 0.21.0 | 6.3 | 0% | no | 0.33.0, 1.18.0 | 30 days |
| P3 | 46 | [CVE-2026-67319](https://osv.dev/vulnerability/GHSA-7q8q-rj6j-mhjq) | axios 0.21.0 | 6.3 | 0% | no | 0.33.0, 1.18.0 | 30 days |
| P3 | 45 | [CVE-2020-28168](https://osv.dev/vulnerability/GHSA-4w2v-q235-vp99) | axios 0.21.0 | 5.9 | 2% | no | 0.21.1 | 30 days |
| P3 | 45 | [CVE-2024-29041](https://osv.dev/vulnerability/GHSA-rv95-896h-c2vc) | express 4.17.1 | 6.1 | 1% | no | 4.19.2, 5.0.0-beta.3 | 30 days |
| P3 | 45 | [CVE-2026-144616](https://osv.dev/vulnerability/GHSA-26pv-57r2-4g6r) | axios 0.21.0 | 6.0 | 1% | no | 0.36.0, 1.22.0 | 30 days |
| P3 | 44 | [CVE-2020-28500](https://osv.dev/vulnerability/GHSA-29mw-wpgm-hmr9) | lodash 4.17.15 | 5.3 | 7% | no | 4.17.21 | 30 days |
| P3 | 42 | [CVE-2026-42034](https://osv.dev/vulnerability/GHSA-5c9x-8gcm-mpgx) | axios 0.21.0 | 5.3 | 0% | no | 0.31.1, 1.15.1 | 30 days |
| P3 | 42 | [CVE-2026-42036](https://osv.dev/vulnerability/GHSA-vf2m-468p-8v99) | axios 0.21.0 | 5.3 | 0% | no | 0.31.1, 1.15.1 | 30 days |
| P3 | 42 | [CVE-2026-42042](https://osv.dev/vulnerability/GHSA-xx6v-rp6x-q39c) | axios 0.21.0 | 5.4 | 0% | no | 0.31.1, 1.15.1 | 30 days |
| P3 | 41 | [CVE-2024-43796](https://osv.dev/vulnerability/GHSA-qw6h-vgh9-j6wx) | express 4.17.1 | 5.0 | 0% | no | 4.20.0, 5.0.0 | 30 days |
| P3 | 40 | [CVE-2026-40175](https://osv.dev/vulnerability/GHSA-fvcv-3m26-pcqx) | axios 0.21.0 | 4.8 | 2% | no | 0.31.0, 1.15.0 | 30 days |

_3 lower-ranked findings are not shown._

### Upgrade plan
Calculated from all findings, not only the ones researched.

- axios 0.21.0: upgrade to **0.36.0** or later
- lodash 4.17.15: upgrade to **4.18.0** or later
- express 4.17.1: upgrade to **4.20.0** or later

### Agent research notes
**CVE-2026-44492**
- Impact: If the portal uses axios to make outbound HTTP requests through a proxy and relies on the NO_PROXY environment variable to bypass the proxy for internal addresses, an attacker controlling the request URL could use an IPv4‑mapped IPv6 address to bypass the proxy. This would allow direct access to internal services (e.g., metadata endpoints) that should be blocked, leading to information disclosure or further exploitation.
- Remediation: Upgrade axios to at least version 0.32.0 (the plan upgrades to 0.36.0, which includes the fix). Verify that the application’s proxy configuration and NO_PROXY handling work as expected after the upgrade.
**CVE-2021-23337**
- Impact: When lodash's template function is used with attacker‑controlled input, it can execute arbitrary system commands. In a portal that processes user‑provided templates (e.g., for email or UI rendering), an attacker could achieve command injection on the server, potentially compromising the host and stealing credentials.
- Remediation: Upgrade lodash to version 4.17.21 or newer. The upgrade plan moves lodash to 4.18.0, which fully addresses this issue. Review any usage of lodash.template and ensure inputs are properly sanitized.
**CVE-2026-44487**
- Impact: During a proxy‑to‑direct redirect flow, axios may forward the Proxy‑Authorization header to the final origin server. An attacker controlling the redirect target could capture these proxy credentials, enabling them to reuse the proxy for further attacks or to bypass network controls.
- Remediation: Upgrade axios to at least version 0.32.0 (plan upgrades to 0.36.0). After upgrading, test that redirects no longer leak the Proxy‑Authorization header.

_Analysis mode: AI research agent (openai/gpt-oss-120b). Priorities are calculated by fixed rules. Check AI-written notes against the linked advisory before acting._
_Agent tool calls: get_advisory(CVE-2026-44492), get_advisory(CVE-2021-23337), get_advisory(CVE-2026-44487), submit_assessment()_

---

## Security risk report: order-service
**Owner:** HellraiserOne | **Criticality:** medium | **Internet facing:** no

The internal Java order-service runs Log4j 2.14.1, exposing critical remote code execution and denial‑of‑service vulnerabilities (CVE‑2021‑44228, CVE‑2021‑45046, CVE‑2021‑45105). An attacker who can influence logged data could achieve full JVM compromise or crash the service. Upgrade Log4j‑core to 2.25.4 (and matching log4j‑api) to fully remediate.

| Priority | Score | Vulnerability | Package | CVSS | EPSS | Actively exploited | Fixed in | Fix within |
|---|---|---|---|---|---|---|---|---|
| P1 | 81 | [CVE-2021-44228](https://osv.dev/vulnerability/GHSA-jfh8-c2jp-5v3q) | org.apache.logging.log4j:log4j-core 2.14.1 | 10.0 | 100% | **YES** | 2.3.1, 2.12.2, 2.15.0 | 2 days |
| P1 | 77 | [CVE-2021-45046](https://osv.dev/vulnerability/GHSA-7rjr-3q55-vv33) | org.apache.logging.log4j:log4j-core 2.14.1 | 9.0 | 100% | **YES** | 2.3.1, 2.12.2, 2.16.0 | 2 days |
| P1 | 75 | [CVE-2021-45105](https://osv.dev/vulnerability/GHSA-p6xc-xr62-6r2g) | org.apache.logging.log4j:log4j-core 2.14.1 | 8.6 | 100% | no | 2.3.1, 2.12.3, 2.17.0 | 2 days |
| P2 | 67 | [CVE-2021-44832](https://osv.dev/vulnerability/GHSA-8489-44mv-ggj8) | org.apache.logging.log4j:log4j-core 2.14.1 | 6.6 | 98% | no | 2.3.2, 2.12.4, 2.17.1 | 7 days |
| P4 | 34 | [CVE-2026-34479](https://osv.dev/vulnerability/GHSA-h383-gmxw-35v2) | org.apache.logging.log4j:log4j-core 2.14.1 | 6.9 | 1% | no | 2.25.4 | 90 days |
| P4 | 34 | [CVE-2026-34480](https://osv.dev/vulnerability/GHSA-3pxv-7cmr-fjr4) | org.apache.logging.log4j:log4j-core 2.14.1 | 6.9 | 1% | no | 2.25.4 | 90 days |
| P4 | 31 | [CVE-2025-68161](https://osv.dev/vulnerability/GHSA-vc5p-v9hr-52mj) | org.apache.logging.log4j:log4j-core 2.14.1 | 6.3 | 1% | no | 2.25.3 | 90 days |
| P4 | 31 | [CVE-2026-34477](https://osv.dev/vulnerability/GHSA-6hg6-v5c8-fphq) | org.apache.logging.log4j:log4j-core 2.14.1 | 6.3 | 1% | no | 2.25.4 | 90 days |

### Upgrade plan
Calculated from all findings, not only the ones researched.

- org.apache.logging.log4j:log4j-core 2.14.1: upgrade to **2.25.4** or later

### Agent research notes
**CVE-2021-44228**
- Impact: If an attacker can cause a crafted string to be logged (e.g., in order data or MDC), Log4j will perform a JNDI lookup to an attacker‑controlled LDAP server, leading to remote code execution on the host.
- Remediation: Upgrade Log4j‑core to version 2.25.4 (or any version >= 2.16.0) which disables the vulnerable JNDI behavior.
**CVE-2021-45046**
- Impact: In non‑default logging configurations using MDC or custom pattern layouts, an attacker can inject malicious JNDI lookups via MDC data, achieving remote code execution despite the earlier fix.
- Remediation: Upgrade Log4j‑core to version 2.25.4 (>= 2.16.0) which fully closes the incomplete‑fix issue.
**CVE-2021-45105**
- Impact: An attacker controlling Thread Context Map values can supply a self‑referential lookup string that causes infinite recursion, resulting in a denial‑of‑service (crash or hang).
- Remediation: Upgrade Log4j‑core to version 2.25.4 (>= 2.17.0) which includes the recursion guard fix.

_Analysis mode: AI research agent (openai/gpt-oss-120b). Priorities are calculated by fixed rules. Check AI-written notes against the linked advisory before acting._
_Agent tool calls: get_advisory(CVE-2021-44228), get_advisory(CVE-2021-45046), get_advisory(CVE-2021-45105), submit_assessment()_