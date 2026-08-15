# Phishing Email Analysis Report

**Analyst:** Venkatesh Prasad A
**Date of Analysis:** August 13, 2026
**Sample ID:** sample-1047.eml
**Classification:** Credential Harvesting / Brand Impersonation Phishing
**Source:** Public phishing sample repository (research/training use)

---

## 1. Executive Summary

A phishing email impersonating **Bradesco**, a major Brazilian bank, was analyzed. The email uses a fake "loyalty points expiring today" lure to drive urgency and direct recipients to a credential-harvesting landing page. Email authentication checks (SPF, DKIM, DMARC) all failed, confirming the sender was spoofed. The embedded phishing link included a personalization parameter containing the target's email address, indicating use of an automated phishing kit that tracks individual victims.

As of this analysis (three years after original delivery), the phishing landing page returns an HTTP 404 error, indicating the infrastructure has since been taken down or rotated — a normal lifecycle pattern for phishing campaigns.

| Attribute | Value |
|---|---|
| Threat Type | Phishing (Credential Harvesting) |
| Brand Impersonated | Bradesco (Brazilian Bank) |
| Delivery Method | Spoofed email, embedded link |
| Attachment Present | No |
| Malicious Macro | No |
| Current Infrastructure Status | Inactive (404) |
| Risk Level (at time of delivery) | High |

---

## 2. Email Header Analysis

| Field | Value | Finding |
|---|---|---|
| From (displayed) | Bradesco S/A `<no-reply@pontosliveloacumulados.com.br>` | Spoofed — not an official Bradesco domain |
| Return-Path | root@localhost.members.linode.com | Mismatched with displayed sender |
| Sending IP | 45.79.193.187 | Linode VPS (generic cloud hosting, not bank infrastructure) |
| SPF | **None/Fail** | `localhost.members.linode.com` not authorized to send for the claimed domain |
| DKIM | **None** | Message not signed |
| DMARC | **Fail** (compauth=fail) | Confirms spoofing; no domain alignment |
| Subject | "Troque seus pontos por milhas aéreas..." | Urgency-based social engineering lure |
| Date Sent | August 2, 2023, 18:30 UTC | Historical sample |

**Assessment:** All three major email authentication mechanisms failed, which is a strong technical indicator of sender spoofing. The mail originated from a generic Linode VPS rather than any legitimate banking infrastructure.

---

## 3. Payload / Body Analysis

The email body was delivered as **Base64-encoded HTML** (`Content-Transfer-Encoding: base64`). Decoding revealed a branded phishing page mimicking Bradesco's "Pontos Livelo" loyalty rewards program.

**Social engineering elements identified:**
- Urgency: "points expire TODAY" (pontos... expiram HOJE)
- Brand trust exploitation: Bradesco logo/branding, official-sounding language
- Call-to-action button: "Resgatar Agora" (Redeem Now)

**Embedded phishing link:**
```
hxxp://188.106.205[.]92.host.secureserver[.]net/.SeusPontos/?hash=<victim_email>
```

**Indicators of a phishing kit:**
1. **Domain mismatch** — link resolves to a generic GoDaddy/SecureServer shared-hosting reverse-DNS name, not any Bradesco-owned domain
2. **Hidden directory path** (`.SeusPontos/`, dot-prefixed) — typical of deployed phishing kit packages
3. **Victim-tracking parameter** (`?hash=<email>`) — personalizes/pre-fills the fake login form and allows the attacker to track which recipients clicked, a signature behavior of mass-distributed phishing kits (e.g., 16Shop-style kits)

No malicious macros, scripts, or attachments were present — this was a pure link-based credential harvesting attempt (no `olevba` VBA detections applied, as the sample is a plaintext `.eml`, not an Office document).

---

## 4. Sandbox / URL Analysis (urlscan.io)

| Finding | Detail |
|---|---|
| Scan Result | HTTP 404 — Not Found |
| Server | Microsoft-IIS/10.0, ASP.NET |
| Hosting Provider | GoDaddy-SXB Host Europe GmbH (AS21499) |
| Server Location | Strasbourg, France |
| Redirect Behavior | HTTP → HTTPS upgrade attempted, still 404 |
| Outgoing Links / Cookies | None |

**Assessment:** The phishing landing page is no longer active. This is consistent with the typical short operational lifespan of phishing infrastructure — pages are frequently taken down within days to weeks of deployment due to abuse reports, hosting provider action, or attacker-side rotation to fresh infrastructure. The *absence* of a live page today does not reduce the historical severity of the campaign at the time of delivery.

---

## 5. VirusTotal Results

| IOC | VT Result |
|---|---|
| Sending IP (45.79.193.187) | 0 detections |
| Phishing host IP (92.205.106.188) | 0 detections |
| Sender domain (pontosliveloacumulados.com.br) | 0 detections |

**Note:** Clean VirusTotal results do not indicate the sample is benign. Phishing infrastructure hosted on legitimate cloud/shared-hosting providers (Linode, GoDaddy) is frequently unflagged, especially for short-lived or narrowly-targeted campaigns that don't generate enough telemetry to trigger reputation engines. Detection absence should always be interpreted alongside header, content, and behavioral analysis — not relied on in isolation.

---

## 6. Indicators of Compromise (IOC) Summary

| Type | Value | Verdict |
|---|---|---|
| Sending IP | 45.79.193.187 | Spoofed sender infra (SPF/DKIM/DMARC fail) |
| Spoofed sender domain | pontosliveloacumulados.com.br | Brand impersonation (Bradesco) |
| Phishing URL | hxxp://188.106.205[.]92.host.secureserver[.]net/.SeusPontos/ | Credential harvesting (now inactive — HTTP 404) |
| Tracking parameter | ?hash=`<victim_email>` | Automated phishing-kit victim tracking |
| Hosting ASN | AS21499 (GoDaddy-SXB Host Europe GmbH) | Shared/disposable hosting infrastructure |

---

## 7. MITRE ATT&CK Mapping

| Technique ID | Name | Relevance |
|---|---|---|
| T1566.002 | Phishing: Spearphishing Link | Primary delivery mechanism |
| T1204.001 | User Execution: Malicious Link | Requires victim to click and submit credentials |
| T1585.001 | Establish Accounts: Social Media / Domains | Spoofed sender domain crafted to impersonate brand |

---

## 8. Recommendations

1. **Block sender domain and IP** at the email gateway (`pontosliveloacumulados.com.br`, `45.79.193.187`), regardless of current URL activity status, to prevent reuse or re-registration.
2. **Enforce/verify SPF, DKIM, and DMARC** policies on inbound mail flow — this message would have been rejected or quarantined under a strict DMARC `p=reject` policy.
3. **User awareness training** focused on urgency-based lures ("expires today," reward/loyalty program themes) common in regional banking phishing campaigns.
4. **Monitor for kit reuse** — the `.SeusPontos/` path and `?hash=` tracking parameter pattern can be used as a detection signature (Sigma/YARA rule candidate) for similar campaigns from the same phishing kit family.

---

## 9. Tools Used

- `exiftool` — metadata extraction
- `olevba` (oletools) — macro/embedded content analysis
- `sha256sum` — file hashing
- MXToolbox — SPF/DKIM/DMARC header analysis
- VirusTotal — hash/IP/domain reputation
- urlscan.io — sandboxed URL detonation and behavioral analysis

---

*This analysis was performed for security research and skill development purposes using a publicly available phishing sample. All indicators are documented for educational/portfolio use.*
