# In-App Rating / Feedback Backend — Cost, Security & Privacy Analysis

> **Status:** **NOT IMPLEMENTED** (intentionally omitted in v0.1.1). This document provides an objective evaluation of why Green Switch does **not** include an in-app rating prompt or remote feedback backend.

---

## 1. Architectural & Privacy Conflict

Green Switch's primary trust promise to non-technical macOS users is:
- **Zero telemetry / zero phone-home traffic**, enforced at the WebView layer via `connect-src 'none'`.
- **Zero external URLs** in `apps/yesil-anahtar/ui/`.
- **Minimal attack surface** maintained by a single developer.

Adding an in-app rating widget backed by a remote HTTP API would directly weaken these guarantees:
- It requires loosening WebView CSP or adding an outbound HTTP client in the UI process, creating a real outbound communication channel that independent auditors must continuously verify does not leak PII.
- Even a "minimal" rating endpoint inevitably exposes user IP addresses, timestamps, and app versions to the server operator (or CDN/hosting logs), contradicting strict zero-telemetry positioning.
- Rating prompts without authentication are trivial to spam with automated bots unless CAPTCHA, device fingerprinting, or user accounts are introduced — all of which harm privacy and UX.

---

## 2. Cost & Maintenance Breakdown (Individual Developer)

| Option | Estimated Monetary Cost | Operational / Legal Burden | Privacy & Trust Impact |
| :--- | :--- | :--- | :--- |
| **A. Custom Rating Backend** (Cloudflare Worker / VPS + DB + abuse protection) | \$0–\$15/month (free tier until traffic/abuse spikes) | Ongoing uptime, TLS/domain renewal (\$10–\$15/yr), anti-spam/rate limiting, GDPR/KVKK log retention compliance, security patching | **High negative impact:** introduces phone-home traffic, IP logging in edge/server logs, weakens zero-telemetry auditability |
| **B. Third-Party Feedback SaaS** (Sentry, PostHog, Typeform, etc.) | \$0–\$29+/month | Third-party DPA, vendor lock-in, SDK bloat | **Unacceptable:** introduces third-party tracking/analytics scripts and external dependencies |
| **C. Zero-Backend GitHub Community Model (Recommended)** — GitHub Stars + Issue Templates + GitHub Discussions | **\$0/month** | **Zero** server maintenance, zero extra credentials/secrets, zero new code or dependencies | **Zero negative impact:** `connect-src 'none'` stays intact, 100% transparent, no fake stars/bots, opt-in only via browser |

---

## 3. Recommendation

Keep Green Switch **100% backend-free**:
1. Do **not** implement in-app rating prompts, telemetry, or a custom feedback backend.
2. Direct users who want to report issues, request features, or share ISP experiences to the repository's **GitHub Issue Templates** and **GitHub Discussions** (recommended to enable in GitHub repository settings).
3. Invite satisfied users organically in the README to star the repository on GitHub — never via automated bots, paid reviews, or deceptive prompts.
