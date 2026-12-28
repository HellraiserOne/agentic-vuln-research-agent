# Latest scan
Run at 2026-12-28 10:08 UTC

| Application | Dependencies | Findings | P1 | P2 | P3 | P4 | KEV | Notification |
|---|---|---|---|---|---|---|---|---|
| payments-api | 3 | 8 | 0 | 3 | 5 | 0 | 0 | unchanged |
| customer-portal | 3 | 33 | 0 | 2 | 31 | 0 | 0 | unchanged |
| order-service | 1 | 8 | 3 | 1 | 0 | 4 | 2 | unchanged |

---

## Security risk report: payments-api
**Owner:** HellraiserOne | **Criticality:** critical | **Internet facing:** yes

The payments‑api service is an Internet‑facing, critical component that processes card payments. Three high‑impact vulnerabilities have been identified in the libraries it ships with: PyYAML 5.3.1 (CVE‑2020‑14343) can lead to remote code execution when untrusted YAML is deserialized; Flask 1.0 (CVE‑2023‑30861) may cause a permanent session cookie to be cached and delivered to other users when the service runs behind a mis‑configured caching proxy; Requests 2.19.0 (CVE‑2018‑18074) can leak authentication credentials on an HTTPS‑to‑HTTP redirect. Because the API is publicly reachable and handles payment data, exploitation could result in full system compromise, session hijacking, or credential theft, endangering cardholder information and the overall integrity of the payment platform. Immediate remediation is required.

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
- Impact: If the application ever loads YAML supplied by an external client (e.g., configuration files, data payloads) using yaml.full_load or FullLoader, an attacker can craft a malicious YAML document that triggers the python/object/new constructor and execute arbitrary code on the host. This would give the attacker complete control over the server handling payment requests.
- Remediation: Upgrade PyYAML to 5.4 (the version fixed for this issue). The upgrade plan already recommends moving from 5.3.1 → 5.4, which fully mitigates the vulnerability.
**CVE-2023-30861**
- Impact: When the API is deployed behind a caching proxy that does not strip or ignore Set-Cookie headers, and the application sets session.permanent = True, the proxy can cache a response containing a user’s session cookie and serve it to other clients. This enables session hijacking, allowing an attacker to act as any logged‑in user and potentially submit fraudulent payment requests.
- Remediation: Upgrade Flask to 3.1.3 (the upgrade plan’s target version). Versions 2.2.5 and 2.3.2 already contain the fix, and 3.1.3 includes all prior patches plus additional hardening. Also verify proxy configuration to ensure it does not cache responses with Set-Cookie.
**CVE-2018-18074**
- Impact: If the service follows a redirect from an HTTPS endpoint to an HTTP endpoint on the same hostname, the Authorization header is forwarded to the insecure URL. An eavesdropper on the network can capture these credentials, which may include API keys or other secrets used to authenticate downstream services.
- Remediation: Upgrade Requests to 2.33.0 (the upgrade plan’s target). The fix was introduced in 2.20.0; moving to the latest stable release guarantees the vulnerability is closed and provides additional improvements and security patches.

_Analysis mode: AI research agent (openai/gpt-oss-120b). Priorities are calculated by fixed rules. Check AI-written notes against the linked advisory before acting._
_Agent tool calls: get_advisory(CVE-2020-14343), get_advisory(CVE-2023-30861), get_advisory(CVE-2018-18074), submit_assessment()_

---

## Security risk report: customer-portal
**Owner:** HellraiserOne | **Criticality:** high | **Internet facing:** yes

The customer-portal is a high‑criticality, internet‑facing web application that allows customers to sign in. Three medium‑severity third‑party library vulnerabilities have been identified in the versions currently in use: CVE‑2026‑44492 and CVE‑2026‑44487 in axios 0.21.0, and CVE‑2021‑23337 in lodash 4.17.15. These flaws could allow proxy bypass, credential leakage, or command injection if an attacker can influence request URLs or template data. Upgrading axios to 0.36.0 and lodash to 4.18.0 (as specified in the upgrade plan) fully mitigates the issues.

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
- Impact: Proxy bypass via IPv4‑mapped IPv6 addresses allows an attacker to reach internal services that should be excluded by NO_PROXY, facilitating network pivoting or data exfiltration.
- Remediation: Upgrade axios to version 0.36.0 (or any >= 0.32.0) which normalises IPv4‑mapped IPv6 addresses and respects NO_PROXY.
**CVE-2021-23337**
- Impact: Command injection through lodash's template function can execute arbitrary system commands if attacker‑controlled data reaches _.template, leading to full system compromise.
- Remediation: Upgrade lodash to version 4.18.0 (or any >= 4.17.21) which removes the unsafe evaluation path.
**CVE-2026-44487**
- Impact: Proxy‑Authorization header may be forwarded to a redirected origin, allowing an attacker controlling the redirect to capture proxy credentials and reuse them for further attacks.
- Remediation: Upgrade axios to version 0.36.0 (or any >= 0.32.0) which prevents proxy credentials from being sent on redirects.

_Analysis mode: AI research agent (openai/gpt-oss-120b). Priorities are calculated by fixed rules. Check AI-written notes against the linked advisory before acting._
_Agent tool calls: get_advisory(CVE-2026-44492), get_advisory(CVE-2021-23337), get_advisory(CVE-2026-44487), submit_assessment()_

---

## Security risk report: order-service
**Owner:** HellraiserOne | **Criticality:** medium | **Internet facing:** no

The order-service runs Log4j 2.14.1, which is vulnerable to high‑severity RCE and DoS flaws (CVE‑2021‑44228, CVE‑2021‑45046, CVE‑2021‑45105). An attacker who can influence logged data could execute arbitrary code or crash the service. Upgrade to Log4j 2.25.4 as per the upgrade plan and verify logging configuration.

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
- Impact: If an attacker can cause the service to log a JNDI lookup string, Log4j will fetch and execute code from an attacker‑controlled LDAP server, leading to full remote code execution on the host.
- Remediation: Upgrade Log4j‑core to version 2.25.4 (or any version >= 2.16.0 where JNDI lookups are disabled).
**CVE-2021-45046**
- Impact: In non‑default logging patterns that use MDC lookups, an attacker controlling MDC data can inject a JNDI payload and achieve RCE even after the initial Log4Shell fix.
- Remediation: Upgrade Log4j‑core to version 2.25.4 and review custom logging patterns to avoid unsafe MDC lookups.
**CVE-2021-45105**
- Impact: An attacker controlling Thread Context Map data can craft a self‑referential lookup that triggers uncontrolled recursion, causing a denial‑of‑service condition (crash/hang).
- Remediation: Upgrade Log4j‑core to version 2.25.4 (which includes the 2.17.0 fix) and validate/sanitize any MDC data used in logging.

_Analysis mode: AI research agent (openai/gpt-oss-120b). Priorities are calculated by fixed rules. Check AI-written notes against the linked advisory before acting._
_Agent tool calls: get_advisory(CVE-2021-44228), get_advisory(CVE-2021-45046), get_advisory(CVE-2021-45105), submit_assessment()_