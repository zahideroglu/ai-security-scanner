# 🛡️ AppSecHunter

<div align="center">

![Version](https://img.shields.io/badge/version-2.3-blue.svg)
![Java](https://img.shields.io/badge/Java-8-orange.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)
![Burp Suite](https://img.shields.io/badge/Burp%20Suite-Compatible-red.svg)

**Agentic, AI-adjudicated security testing for Burp Suite**

[Status](#-status-and-limitations) • [Features](#-features) • [Detection](#-how-detection-works) • [Auth Matrix](#-authorization-matrix) • [Scenario BOLA](#-scenario-based-bolaidor) • [Login Profiles](#-login-profiles-fresh-sessions-moved-here-2026-06-25) • [WAF/FW](#-waffw-evasion-min-istek-maks-bulgu) • [Install](#-installation) • [Usage](#-usage) • [Config](#-configuration)

**🇬🇧 English** · [Türkçe](README.tr.md)

</div>

---

## 🤖 A Burp AT style agent on your own model

PortSwigger's Burp AT plans and runs testing with Burp's tools, on PortSwigger's AI infrastructure, paid with AI credits (a monthly Starter allowance with a Professional licence, then larger packages or extra credits). AppSec Hunter aims for the same way of working with **the model you choose**: a local model on your own machine (Ollama, LM Studio, llama.cpp, vLLM) or your own API key for Anthropic, OpenAI, Gemini, Azure OpenAI, OpenRouter, Mistral and others.

| | Burp AT | AppSec Hunter |
|---|---|---|
| Model | PortSwigger's AI infrastructure | Your local model or your own API key |
| Cost | AI credits | Your own compute or provider bill; nothing per scan to us |
| Traffic leaves your machine | Yes, to PortSwigger's AI service | Not with a local model; cloud calls mask secrets first |
| Explain / explore a request or issue | Yes | Yes: right-click **Explain selection**, **Explore this request**, **Explore this issue** |
| Agent you can steer | Yes | One conversation per task; Manual, Smart or Autonomous modes, per-tool approval, effort level, requests logged to the site map |
| Skills | PortSwigger's | Bundled skills (IDOR/BOLA, API security, business logic, JWT, mass assignment, cache deception, SSRF, GraphQL, OAuth, file upload, race condition) plus your own Markdown skills |
| Measured detection quality | See PortSwigger | **Not yet measured**: the [Juice Shop benchmark](docs/benchmark.md) is ready to run, its results table is empty |

Burp AT details are from PortSwigger's documentation as of December 2026. AppSec Hunter is an independent project, not affiliated with PortSwigger.

## 📋 Overview

**AppSecHunter** is a Burp Suite extension that combines a **fast, deterministic OWASP scanning engine** with a full **agentic AI layer** for triage, adjudication, access-control matrix testing, and a built-in security assistant. Works with **cloud** (OpenAI-compatible) or **local** AI models (Ollama / LM Studio / llama.cpp), so your traffic can stay on your machine.

> ### 🆕 New in v2.3 — saved accounts stay on their own site
> - **Security fix, update from v2.2 or earlier:** a scan could sign in with the saved accounts of another site and send their sessions to the target. An account is now used on its own site only, unless you allow it for another host.
> - **Start from an address**: name a site or type it; no Proxy traffic is needed first.
> - **See what a task is doing**: step, elapsed time, waiting for approval, done. **Stop** also ends signing in.
>
> ### New in v2.2 — work with the agent in a conversation
> - **Task tab**: tell the agent what to test and steer it as it works; it uses Burp's site map, Proxy history, Repeater and the built-in checks, and asks before risky requests.
> - **Tasks survive a restart**, encrypted, per Burp project.
> - **JavaScript analysis** and a **signed-in crawl** find endpoints the interface does not show.
>
> The full list is in the [changelog](#-changelog).

> ### Earlier (2026-06 → 2026-07) — access-control–first, WAF-aware, banking-grade
> The tool now leans into what Burp's own scanner **cannot** do well: **IDOR / BOLA / BAC (broken access control)**. Highlights of the current line:
> - **Ownership-aware IDOR/BOLA** (`OwnershipOracle`) — public-resource + own-data discriminators remove the two biggest IDOR false positives; a candidate is reported only when another owner's identity data is in the response. Also covers **nested / array JSON ids** (`{"account":{"id":…}}`, `[{"orderId":…}]`) that Burp's flat parameter model misses, plus **write-IDOR** (PUT/PATCH replay with a status oracle, consent-gated).
> - **AI-only by default** — the deterministic module barrage and `/logs`,`/api` directory brute-forcing are **off by default**; a scan focuses its requests on IDOR/BOLA/BAC. (SQLi & XSS checks were **removed** — Burp covers those.)
> - **WAF / firewall aware ("min istek, maks bulgu")** — one global `SharedRateLimiter` funnels *every* request under a per-minute ceiling with jitter, plus a reactive per-host WAF circuit-breaker. Fewer, smarter requests instead of a blocking-triggering barrage.
> - **Banking-grade login profiles** — a capture-from-history wizard mints **fresh sessions per scan**; pick which body field is `{user}`/`{pass}` (for complex JSON logins), auto-configures body-carried sessions (e.g. Gateway `sessionToken`), copy/search, and actionable login diagnostics.
> - **Secrets stay out of the repo and out of the jar** — keys resolve from environment variables or `~/.appsechunter/secrets.json`; bundling them into a jar for an internal hand-out is an explicit opt-in. See [Credentials](#credentials--secrets).
>
> **Read [Status and limitations](#-status-and-limitations) first** — it says what has and has not been verified.

**v2.0** adds three major capability pillars; **v2.1** builds scenario-based ground-truth BOLA/IDOR on top and consolidates the UI to a single-click "scan everything" workflow:

| Pillar | What it does |
|--------|-------------|
| **Authorization Matrix** | Automatically discovers roles from history, builds a role × endpoint matrix, and hunts BOLA/IDOR/privilege-escalation with three AccessOracle verdict rules |
| **AI Adjudication** | Inferential findings are reviewed by the AI before they reach you; refuted ones are hidden from the Findings tab and Burp Issues (and stored as false positives). Factual findings (a header that is literally missing) are not put to a vote |
| **Deterministic modules (B01–B06)** | Stand-alone checks in the opt-in heuristic layer: error forcing, HTTP method, transport, content discovery, parameter guessing, brute-force success-detection. They are independent modules, not confirmation probes attached to other findings |
| **Scenario-Based BOLA/IDOR** *(v2.1)* | Builds an `AccessModel` (which identity was seen accessing which object, from history + active discovery), then replays each object under the other identities (`ScenarioAccessTester`) and lets the agent work over the same model. A result is reported as **confirmed** only when the two identities are proven to be different accounts; otherwise it is surfaced as a single **needs-review** lead |
| **One-click "Hepsini Tara"** *(v2.1)* | Single right-click item fires the campaign in background threads: auto auth-matrix, AI-framework fingerprint, and (with AI configured) one merged access-control run — single-identity IDOR, cross-owner BOLA, chain BOLA, agentic pass — plus the AI site hunt. The deterministic fast/site scans are added only when the heuristic layer is enabled |

> ⚠️ Active and autonomous scanning send real attack requests. Use **only on systems you are authorized to test.**

---

## 🧪 Status and limitations

This is a working research tool, not a measured product. What that means concretely:

**Verified**
- Builds on JDK 8 (`./gradlew jar`). The unit tests (`./gradlew test`, JDK 12) cover the pure decision logic: which HTTP methods may be sent, the WAF circuit breaker, the access-control gate, sign-in / dead-session detection, finding classification (including under a Turkish default locale), the distinct-account proof, credential redaction, the scan marker, the AI-framework probe's decisions and the verifier's reply parsing.

**Not verified**
- **Detection quality has not been measured.** [`docs/benchmark.md`](docs/benchmark.md) defines a scorecard (precision, recall, fabricated-critical count) against OWASP Juice Shop / DVWA; its run history is empty. There are no precision or recall numbers, so treat every finding as a lead to verify.
- Live use is limited. v2.2 was tried in Burp Suite Community 2023.3.3 against small practice servers. v2.3 was tried briefly in Burp Suite Professional against one real web application, read-only and without a signed-in account: JavaScript analysis, crawl, authorization matrix, approval cards and Stop. **Not** tried live: a full scan from start to end, a scan with two signed-in accounts there, and restoring tasks after a Burp restart with the real macOS Keychain.

**Known limitations**
- *Single-identity IDOR* swaps numeric ids only and reports a candidate only after an AI confirmation. Two objects of the same owner can look like "another owner's data" to it.
- *Cross-owner BOLA* can only confirm a finding when two identities are proven to be different accounts — in practice, configure login profiles for at least two accounts. "Ownership" is inferred from "accessed with HTTP 200", so data shared between accounts can still be flagged.
- *APIs that read with POST* (gateway / RPC style) are tested only with the test-environment consent, because the same replay would re-submit a real write.
- *WAF breaker*: a WAF that blocks with a bare 403 and no recognisable block page is not detected.
- *Agent prompts*: secrets are masked only for hosted providers. Local and Enterprise Gateway models receive the traffic as it is.
- *Task conversation*: small local models (8B) find a planted flaw in some runs and miss it in others. There is no token or cost quota, and one task does not split its work over parallel agents. Tasks are kept across restarts on macOS only.
- Built on the legacy Burp Extender API. The local database is one file shared by all engagements.

---

## ✨ Features

### 2026-06 → 2026-07 — Access-control focus, WAF-aware, banking login profiles
- 🔓 **Ownership-aware IDOR/BOLA** — `burp.authz.OwnershipOracle` provides the comparisons (body equivalence, owner-identity tokens, auth stripping); `IdorModule` uses them with an **anonymous public probe** and an invalid-id control, and keeps a candidate only when a *foreign owner's* identity data is in the response. One identity cannot prove ownership, so the candidate is reported only after the AI confirms it (suppress-unless-confirmed).
- 🧬 **Nested / array JSON id IDOR** — `burp.scan.JsonIds` extracts id-like fields at any depth (`{"account":{"id":1}}`, `[{"orderId":1},{"orderId":2}]`) and swaps them surgically (byte-offset splice, no re-serialize), feeding both single-session IDOR and the cross-owner ownership model.
- ✍️ **Write-IDOR / mutating BOLA** — with the per-scan test-environment consent, `ScenarioAccessTester` replays a victim's **PUT/PATCH** as the attacker (the body the owner already sent) with a status oracle (valid id → GRANTED, invalid id → DENIED). It is Critical/confirmed only when that control was built, answered and denied; otherwise it is a needs-review lead. A **DELETE is never replayed**. A replayed PUT/PATCH is a real write: if the endpoint is vulnerable the object is rewritten with that (possibly stale) body.
- 🎯 **Single-identity endpoint-param IDOR always runs** — parameter → IDOR (value-swap + ownership) runs on the host's id-bearing endpoints **in addition to** cross-owner BOLA. Probing and the foreign-owner check are deterministic; **reporting needs an AI confirmation**, so with no AI configured this pass can find candidates but reports none. Read-only by default (GET/HEAD/OPTIONS); POST is included only with the test-environment consent; PUT/PATCH/DELETE are never id-swapped.
- 🚦 **WAF/FW evasion — "min istek, maks bulgu"** — a single global `burp.engine.SharedRateLimiter` funnels every target request under a configurable **per-minute ceiling** (default 100/min) + per-second smoothing + jitter (FW protection), plus a reactive **per-host WAF circuit-breaker** (`noteResult` / `isHostBlocked`, slow-on-first-signal, 15 min host cool-down; the 25 s bounded send applies to the deterministic engine's probes). See [WAF/FW evasion](#-waffw-evasion-min-istek-maks-bulgu).
- 🔑 **Banking-grade login profiles** — capture from proxy history; **field-mapping pickers** choose which body field is `{user}`/`{pass}` (for complex JSON logins where auto-detect can't); **body-carried session** auto-config (token injected into a JSON field like Gateway `sessionToken`, not an `Authorization` header); **Copy** a profile; **search** the history picker; **OTP/STS login warning**; and rich `LoginManager` diagnostics (HTTP status, empty-vs-missing token, response preview) instead of a dead-end "token not found".
- 🧭 **AI-only by default** — `heuristicScanEnabled = false` and `contentDiscoveryEnabled = false`: the deterministic OWASP-module barrage and `/logs`,`/api` directory brute-forcing are off; the access-control layer (matrix + scenario BOLA + agentic) still runs. Flip either flag in settings to re-enable.
- 🌍 **Bilingual UI (TR/EN)** — `burp.i18n.I18n` catalog (800+ keys) + language switch; finding text renders in the selected language. Not yet bilingual: the DOCX report (Turkish) and some verification notes.
- 📦 **Secrets** — `burp.SecretsProvider` resolves keys env → `~/.appsechunter/secrets.json` → a jar-bundled `/secrets.json`. The bundled file is left **out** of the jar unless you build with `-PbundleSecrets=true`.

### Core engine
- ⚡ **Fast deterministic OWASP engine** — an **opt-in** heuristic layer (`heuristicScanEnabled`, off by default) of active modules, parallel request sending, global rate limiting, dedup. Per-endpoint time depends on the rate limits (not measured).
- 🤖 **Cloud or local AI** — OpenAI-compatible cloud endpoint or a local model (Ollama / LM Studio / llama.cpp) with presets, model auto-discovery, and a connection test.
- 🧭 **Staged AI detection pipeline** — 7 visible stages (Recon → Hypothesis → Test Plan → Execute → Analyze → Verify → Report).
- 🌐 **Two scan scopes** — single request, or **Whole Site + History** (site map + proxy history, merged + deduped; POST/parameterized prioritized).
- 📊 **Visual Detection tab** — per-run sub-tabs, live Active Tests table, counters, progress bar, request/response preview per row.

### v2.1 — Scenario-based BOLA/IDOR (ground truth)
- 🎯 **AppAccessModel** — `AccessModelBuilder` builds an object map from proxy history: an identity is *recorded as owner* of the ids it accessed with HTTP 200 (an inference — shared data it merely viewed is recorded the same way); silent active discovery replays those GETs and drops the ones now refused.
- 🔐 **ScenarioAccessTester** — for each attacker A × object recorded under B≠A, replays B's request *as A* (`MultiSessionTester.replayAs`), with an anonymous probe (public data) and an invalid-id control. The result is **confirmed** only when A and B are proven to be different accounts (A was refused another object of B, or a second known-distinct account read the same object, or their own identity data is disjoint); then the AI may still refine it. Without that proof the pair's results become one **needs-review** finding. Finding label: **BOLA (Ground-Truth)**.
- 🤖 **Agentic BOLA driver** — `AgentPentestEngine.setAccessModel(model)` injects the full ownership map into the agent's context ("A owns {…}; B owns {…}; intended policy …") so the ReAct agent drives provable cross-owner / multi-step scenarios using existing `send_request` / `replay_as_session` / `compare` actions.
- 🖱️ **One-click "Hepsini Tara"** — `startEverything` fires the campaign after one confirmation: auto auth-matrix + AI-framework fingerprint always; with AI, the merged access-control run and the AI site hunt; the deterministic fast/site scans only when the heuristic layer is on.
- 📋 **Scanner toolbar slimmed** — removed Quick Tests / Dynamic Tests / AI Autonomous buttons; toolbar now: **🚀 Hepsini Tara** + New Scan + Scan Domain + Close Tab.

### v2.0 — AI adjudication
- 🧠 **AI Adjudication** — inferential candidates from the deterministic engine are evaluated by the AI before reporting. Refuted findings are hidden from the Findings tab and Burp Issues and stored as false positives. If the AI cannot be reached, scanning continues but an unverified high-severity claim is capped (fail-closed), and a candidate that needs confirmation stays hidden.
- 🔎 **AI-driven BOLA/IDOR** — `IdorModule` captures baseline and manipulated response bodies; the AI compares them to confirm real cross-owner data leakage rather than cosmetic differences.

### v2.0 — Authorization Matrix
- 🔐 **Authorization Matrix (Yetki Matrisi)** — role × endpoint access-control matrix built on `MultiSessionTester.replayAs`. Automatically harvests roles from proxy history (`SessionHarvester`) and tests every combination.
- 🎯 **AccessOracle** — each cell is `GRANTED / DENIED / ERROR`. Three violation rules: V1 an anonymous caller is granted a protected path; V2 a low-rank role is granted a privileged path; V3 two identities receive the *same* object that carries personal data (deterministic comparison, reported as needs-review — the matrix has no ownership information).
- 📋 **Visual matrix tab** — colour-coded grid, CSV and HTML export.
- ⚠️ **Mutating-method consent** — POST/PUT/PATCH matrix replays run only with the per-scan test-environment consent; a DELETE is never replayed.

### v2.0 — Report-reproduction probes
- 🔬 **B01 Error Forcing** — triggers verbose server error pages to surface stack traces and framework banners.
- 🔬 **B02 HTTP Method** — TRACE and OPTIONS against the site root (no PUT/DELETE is sent).
- 🔬 **B03 Transport** — checks the HTTP→HTTPS redirect (HSTS absence is reported by the misconfiguration module).
- 🔬 **B04 Content Discovery** — a short list of sensitive paths; runs only when `contentDiscoveryEnabled` is on.
- 🔬 **B05 Param Guess** — appends privilege-style parameters (`admin`, `isAdmin`, `role`, `internal`, `showAll`, `draft`, …).
- 🔬 **B06 Brute Force** — a small fixed number of login attempts to detect missing lockout / rate limiting (intrusive).
- 🔬 **B07–B08 Raw-Request Escape Hatch** — `Probe.rawRequest` / `overrideService` + `RequestKit` let modules send fully custom HTTP requests outside the normal parameter-mutation loop.

### Ambient Copilot
- 🛰️ **Ambient Security Copilot** — passively watches proxy traffic, scores endpoints **LLM-free**, surfaces a live **Opportunities** feed with one-click *Test / Quick scan / Ignore*.
- 🎯 **Autonomous background hunter** — **auto-starts on extension load** *(2026-06-25)* and tests queued in-scope endpoints, read-only (GET/HEAD/OPTIONS bases), under the shared rate limiter and the concurrency setting. The token and time budgets default to **0 = unlimited** — set them in Settings. Stop it any time from the **kill switch in the Copilot panel**. With an empty Burp scope nothing is hunted.
- 📖 **Playbook-driven agentic pentester** — ReAct (observe→reason→act) loop specialized per endpoint by editable Markdown playbooks (IDOR/BOLA, business logic, auth/JWT, mass-assignment, multi-step).
- 🧠 **Learning loop** — stored findings and false-positive marks adjust the per-host triage score of a vulnerability class (a nudge, not a hard filter).

### General
- 💬 **Security Assistant** — built-in chatbot for vulnerability questions, exploitation guidance, and remediation advice.
- 🛡️ **Per-scan safety gate** — when the heuristic layer is on, its intrusive tests (brute force, file upload, active SSRF) are enabled, and every scan that would fire them — from the context menu or the Copilot — first shows a **per-scan confirmation dialog**. State-changing replays need a separate test-environment consent; `burp.scan.MethodPolicy` is the single rule for which HTTP methods may be sent.
- 🔎 **Single Findings view** — all findings in one place with run-level de-duplication, Burp Issues integration, a reproduction note per finding (recorded requests with credentials stripped — no exploit code), and export.

---

## 🔬 How detection works

| Approach | Speed | When to use |
|----------|-------|-------------|
| **Fast Active Scan** (deterministic) | depends on rate limits | Opt-in heuristic layer. Modules send probes and judge by deterministic signals; the AI adjudicates inferential candidates before reporting. |
| **Authorization Matrix** | seconds–minutes | Discovers roles automatically, then tests every role × endpoint combination for BOLA/IDOR/priv-esc. |
| **Scenario-Based BOLA/IDOR** *(v2.1)* | minutes (capped at 80 replays) | Builds an object map from history and replays each object under the other identities. Confirmed only with proof that the identities are different accounts; needs ≥ 2 accounts to prove anything. |
| **Agentic BOLA** *(v2.1)* | adaptive, budgeted | AI drives cross-owner + multi-step scenarios using the ownership map; owns stages + reports internally. |
| **Ambient Copilot** (passive) | instant, LLM-free | Watches proxy traffic, scores endpoints, surfaces Opportunities while you work. |
| **Agentic / Playbook** (AI pentester) | adaptive, budgeted | ReAct loop specialized by playbooks; hunts access-control / logic / auth flaws. Manual or autonomous. |
| **AI Staged** | slower (per-request AI) | Recon→plan→execute→verify, shown stage by stage. |

### OWASP module coverage (deterministic)

> **SQLi & XSS are intentionally NOT covered** — Burp's own scanner does those well; the `InjectionModule` (and the GraphQL tester) were **removed** so AppSecHunter concentrates on the access-control gap. (`Signals.hasSqlError` is retained purely as an IDOR false-positive guard.)

| Module | Class | Detects |
|--------|-------|---------|
| **IDOR** | A01 | **Numeric** id swap (neighbour ids) in URL path, params **and nested/array JSON bodies**; **ownership-aware** (public + own-data discriminators); reported after AI confirmation. Non-numeric ids (UUIDs) are not swapped here — the chain tester handles ids taken from other responses |
| **Access Control** | A01 | Auth/cookie removal + JWT `alg=none` forgery → resource still served (write-IDOR lives in the cross-owner tester, not this module) |
| **Misconfiguration** | A05 | Missing security headers, CORS reflection, version banners, insecure cookie flags |
| **SSRF / Open Redirect** | A10 | Open redirect; cloud-metadata SSRF probe (intrusive, no out-of-band confirmation) |
| **CAPTCHA bypass** | — | Weak/omittable CAPTCHA on protected flows |
| **Brute Force** | A07 | Missing rate-limit / account-lockout on login (intrusive) |
| **File Upload** | A04/A05 | Dangerous-extension upload acceptance (intrusive) |

> These deterministic modules form the **opt-in** heuristic layer (`heuristicScanEnabled`, **off by default**). The default AI scan runs the **access-control layer** (auth matrix + ground-truth/agentic BOLA + ownership-aware IDOR) instead.

### Deterministic module ids (B-series)

These are stand-alone modules of the opt-in heuristic layer. They do not run as confirmation probes for other findings.

```
B01 Error Forcing       — verbose error pages, stack traces, framework banners
B02 HTTP Method         — TRACE / OPTIONS against the site root
B03 Transport           — HTTP→HTTPS redirect
B04 Content Discovery   — a short list of sensitive paths (only with contentDiscoveryEnabled)
B05 Param Guess         — privilege-style parameters (admin, isAdmin, role, internal, showAll…)
B06 Brute Force         — missing lockout / rate limiting on login (intrusive)
Raw request             — Probe.rawRequest + RequestKit let a module send a fully custom request
```

---

## 🔐 Authorization Matrix

The **Yetki Matrisi** tab provides automated BOLA/IDOR/privilege-escalation testing across multiple roles.

### How it works

1. **Role harvesting** — `SessionHarvester` scans proxy history for distinct authenticated sessions. A role is named from a JWT role claim when there is one, otherwise `session-N`. You can also add a session from the context menu, or configure login profiles.
2. **Endpoint seeding** — endpoints come from proxy history and the Burp site map. Logout-style endpoints are never replayed.
3. **Matrix replay** — for each role × endpoint combination, `MultiSessionTester.replayAs` replays the request under that session's credentials.
4. **AccessOracle** — each cell is `GRANTED / DENIED / ERROR`; three rules turn cells into candidate violations:
   - **V1** — an anonymous caller is granted a protected path
   - **V2** — a low-rank role is granted a privileged path
   - **V3** — two identities receive the *same* object and it carries personal data (deterministic; reported as needs-review, because the matrix does not know who owns the object)
5. **Colour-coded grid** — export as CSV or HTML.

### Running the matrix

The matrix runs as part of **Hepsini Tara — Tam Otomatik** (right-click a request → AppSecHunter).

### 🔐 Login Profiles (fresh sessions) *(moved here 2026-06-25)*

The **Yetki Matrisi** tab has a **🔐 Login Profilleri** button that opens a self-contained dialog (`burp.authz.LoginProfilesDialog`) for managing login profiles — the credentials the engine replays to mint **fresh sessions per scan** for the matrix, BOLA, and scenario tests. *(Previously these lived under Settings → AI Pentester.)*

- Table-based **➕ Add / ✏️ Edit / 📋 Copy / 🗑️ Delete / 🔑 Test**, with an **⚙️ Advanced (JSON)** escape hatch behind a toggle. Each profile is one role; **Copy** duplicates it under a unique name for the next account.
- **➕ Add** opens a capture wizard: pick a login request from the **searchable** proxy-history picker (login-looking requests first, live filter, full history) → the form auto-fills (URL, method, credentials, token JSON-path auto-detected by `LoginProfileBuilder`).
- **Identity mapping for complex JSON logins** — banking/mobile logins often bury the identity in the body among several id/secret-looking fields (`UserName`, `CustomerId`, `ExtUPassword`, `Password`…). Two pickers let you choose exactly **which body field is `{user}`** and **which is `{pass}`**; the template is always re-derived from the immutable captured body, so switching a mapping never corrupts another field. The request-body box is large and editable for manual `{user}`/`{pass}` marking.
- **Body-carried sessions** — when the minted token isn't an `Authorization` header but a JSON body field (e.g. Gateway `sessionToken`), capture auto-detects the empty session-carrier field and injects the token there on every replay.
- **Actionable diagnostics** — **🔑 Test** reports HTTP status, the `Success` flag, whether the token field resolved-but-was-**empty** vs. **missing**, and a response preview; `[LoginManager]` lines go to Burp's Output (and the scan log). A single-use **OTP/STS login** capture is flagged so you grab the plain `IsStsLogin:false` login instead.
- **Minted once per campaign** — the auth-matrix, ground-truth BOLA and agentic hunts share one 5-minute session mint (guarded on the shared `MultiSessionTester`), so 3 accounts = 3 logins, not 9. If every profile fails, the login is **not retried** within that window unless the profiles change (repeated failed logins can lock an account).
- Persists **directly** via `SettingsManager` — no Settings "Save" needed.

---

## 🎯 Scenario-Based BOLA/IDOR

The ground-truth engine *(v2.1)* goes beyond blind id+1 fuzzing by building a **provable ownership map** before testing.

### How it works

1. **AccessModelBuilder — history pass** — scans proxy history for every authenticated identity (from `SessionHarvester`). An identity is *recorded as owner* of an object if it accessed that path/param with HTTP 200. This is an inference: data an identity merely viewed (shared or reference data) is recorded the same way.
2. **AccessModelBuilder — active discovery** — re-sends those GET requests to validate the map; ones now returning 401/403/404 are dropped.
3. **ScenarioAccessTester** — for every attacker A × object recorded under B≠A:
   - replays B's request *as A*; skips it if an anonymous caller gets the same body (public), or if it equals the invalid-id control or A's own object;
   - decides whether A and B are **different accounts**. One account appears as several identities whenever it has more than one live session (a second login, or a login profile for the account you browsed with), so this must be proven: A was refused another object of B · a second, known-distinct account read the same object · A's and B's own identity data is disjoint;
   - **proven** → `BOLA (Ground-Truth)`, confirmed (the AI may still refute it); **not proven** → the pair's results are folded into one needs-review finding that says so.
4. **Agentic mode** — `AgentPentestEngine.setAccessModel(model)` puts the same map into the agent's context; the agent can report a finding only by citing a response it obtained and compared itself.

> To get confirmed cross-owner findings, configure login profiles for **at least two different accounts**.

### Running scenario tests

Both modes fire automatically as part of **Hepsini Tara — Tam Otomatik** (when AI is configured).  Manual triggers:

```
Right-click a request → AppSecHunter → (via Hepsini Tara — or previously via Sessions menu)
```

> Read-only by default (GET/HEAD/OPTIONS). With the test-environment consent POST/PUT/PATCH replays are added; a DELETE is never replayed by the matrix, cross-owner or id-swap engines.

---

## 🧠 AI Adjudication

When an AI model is configured, inferential candidate findings are reviewed by the AI before they are reported.

| Verdict | Action |
|---------|--------|
| **Confirmed** | Finding reported normally |
| **Refuted** | Hidden from the Findings tab and Burp Issues; stored in the local database as a false positive |
| **Split / uncertain** | Reported with capped confidence and a manual-review note |
| **AI unavailable** | A finding already proven deterministically stands; any other is capped (effective severity drops) and marked "verify manually"; a candidate that *requires* confirmation stays hidden |

- **Not put to a vote**: factual passive findings (a header is literally absent, a banner is literally present).
- **Access-control comparisons** go through a deterministic gate first (`AIFalsePositiveFilter.accessControlGate`), with different rules for "same identity, other id" and "same request, other identity"; the AI is asked only when the gate cannot decide.
- **Agent findings** need evidence the agent itself produced and compared; a verifier reply without a verdict counts as "not verified", never as a confirmation.

---

## 🚦 WAF/FW evasion ("min istek, maks bulgu")

Two asymmetric threats are handled differently: a **firewall** that bans your IP for a day if you exceed a session/minute rate (must be avoided *proactively*), and a **WAF** that silently drops requests for 5–15 minutes when it sees an attack pattern (can be handled *reactively*).

- **One global funnel** — scan modules, agents, the ambient hunter, the matrix, logins and baselines go through a single `burp.engine.SharedRateLimiter`. (Known gap: the matrix's session-keeper relogin does not yet.) Changing the limits in Settings takes effect immediately.
- **Per-minute ceiling + jitter** — a configurable hard cap (default **100 req/min**) with per-second smoothing and randomized spacing keeps you structurally under the firewall's limit; work is never dropped, only spread over time.
- **Reactive WAF circuit-breaker** — a response counts as a block signal when there is none (dropped), it stalls, it is a 429/503, or its body is a WAF block page (`Signals.looksLikeWafBlock`). A plain **403 is not a signal**: for an access-control tester it is the application correctly refusing a foreign object. After three signals the host is halted for 15 minutes so the rest of the campaign continues elsewhere. Consequence: a WAF that blocks with a bare 403 and no recognisable page is not detected by the breaker — the per-minute ceiling is the protection there. The silent-drop "blackhole" is caught by a 25 s bounded send in the deterministic engine.
- **Volume trimming** — SQLi/XSS/GraphQL removed, directory brute-forcing off by default, AI router set to `ai` (1–3 relevant playbooks per endpoint instead of all), and preconditions gate low-yield probes. Net effect: far fewer requests, negligible detection loss.

Tune from **Settings → Detection Engine**: `maxRequestsPerMinute`, `maxRequestsPerSecond`, parallelism, and agent concurrency (defaults: 100/min, 3/s, 2 parallel probes, 2 agents).

---

## 🚀 Installation

### Prerequisites
- **Burp Suite** (Community or Professional)
- **JDK 8** to build (`tools.jar` is required — a JRE alone is not enough)
- For AI: a cloud API key **or** a local model server (e.g. `ollama serve`)

### Build from source
```bash
# IMPORTANT: point JAVA_HOME at a real JDK 8 (not the system JRE)
export JAVA_HOME=/Library/Java/JavaVirtualMachines/jdk1.8.0_241.jdk/Contents/Home
./gradlew clean jar
# Output: build/libs/appsechunter-2.3.jar
```

### Load in Burp
**Extensions → Installed → Add → Extension type: Java →** select the jar. The Output tab prints a banner and `loaded successfully`. Burp does **not** hot-reload — to update, **Remove** the old entry and **Add** the new jar.

### Credentials / secrets
API credentials are **never hardcoded in source**. They are resolved at runtime, in order:
1. **Environment variables** (for CI / headless): `APPSEC_API_KEY`, `APPSEC_GW_USERNAME`, `APPSEC_GW_PASSWORD`, `APPSEC_GW_CLIENT_ID`, `APPSEC_GW_CLIENT_SECRET`, `APPSEC_GW_SUBJECT`, `APPSEC_GW_API_URL`, `APPSEC_GW_TOKEN_URL`, `APPSEC_GW_MODEL`, `APPSEC_GW_ENDPOINT_CODE`.
2. **`~/.appsechunter/secrets.json`** (recommended for desktop Burp) — lives in your home dir, outside any repo, so it can never be committed. Example:
   ```json
   {
     "apiKey": "sk-...",
     "gatewayUsername": "...",
     "gatewayPassword": "...",
     "gatewayClientId": "...",
     "gatewayClientSecret": "...",
     "gatewayRequestedSubject": "...",
     "gatewayApiUrl": "https://llm-gateway.example.com/v1/chat",
     "gatewayTokenUrl": "https://sso.example.com/realms/x/protocol/openid-connect/token",
     "gatewayModel": "your-gateway-model",
     "gatewayEndpointCode": ""
   }
   ```
   `gatewayEndpointCode` is only for gateways that expect the chat payload wrapped as `{"endpointCode": "...", "jsonData": "<payload>"}`; leave it empty to post a plain OpenAI-style body.
   `chmod 600 ~/.appsechunter/secrets.json` is recommended.
3. **Jar-bundled `/secrets.json`** (classpath) — opt-in, for an internal hand-out only: put a `src/main/resources/secrets.json` (same schema as above) in place and build with `./gradlew jar -PbundleSecrets=true`. Without that flag the file is **left out of the jar**. It is gitignored (`**/secrets.json`) so it never lands in the repo.
4. **Settings → API** in the UI — whatever you type is persisted by Burp's own extension-settings store.

If none is set, the relevant field is simply blank until you fill it in. See `burp.SecretsProvider`.

> Only bundle keys for **internal, authorized** distribution — the jar is not encrypted; anyone with it can read the embedded keys.

---

## 🎮 Usage

1. **Settings → API Configuration** — choose provider:
   - **Hosted API (API key)**: pick a **preset** (see the table below) to fill the base URL and the right request format and key header, paste your API key, set the model, click **Test Connection**. **Mask secrets before sending to the cloud** is on by default.
   - **Local LLM**: pick a preset (Ollama `:11434/v1`, LM Studio `:1234/v1`, llama.cpp `:8080/v1`, vLLM `:8000/v1`, LiteLLM `:4000/v1`), refresh models, no key needed.
   - **Enterprise Gateway** *(advanced)*: OAuth token-exchange (e.g. Keycloak) → your internal LLM gateway. Set the gateway URL and token URL in the panel (or in `secrets.json`). Certificates are verified: an internal CA has to be in the trust store of the Java that runs Burp.
2. *(optional)* **Settings → Detection Engine → Ambient card** — passive triage and the autonomous hunter are **on by default** *(2026-06-25)*; here you only tune their **budgets** (token / time / concurrency), min score, and router mode. The hunter auto-starts on load — stop it from the **Copilot panel kill switch**.
3. **Browse the target** through Burp's proxy so requests land in the site map / history (feeds ambient triage and role harvesting).
4. **Task** tab: pick the target and the control mode, then write what you want tested, or right-click a request → **Add to task** first. Approve, reject or redirect the requests the agent asks about.
5. For the one-click campaign instead, **right-click a request → AppSecHunter →**:
   - **Hepsini Tara — Tam Otomatik** *(recommended)* — one confirmation dialog, then the campaign fires in background threads: **auto auth-matrix** and the AI-framework fingerprint always; with AI configured, the AI site hunt and one merged access-control run (single-identity IDOR, **cross-owner BOLA**, chain BOLA, **agentic pass**). The deterministic fast/site scans are added only if the **heuristic layer** is enabled. Fresh login sessions are minted from your login profiles. Launching from a request outside Burp's scope asks first.
   - **Tara — Sadece bu istek (hızlı)** — fast deterministic scan + AI playbook for the selected request only.
   - **Add Session (rol ekle — opsiyonel)** — manually add a role cookie/header to improve matrix accuracy.
   - **Login isteği olarak kaydet** — store the selected request as a login for session renewal.
6. **Advanced → Full scan** can also be started directly: pick a target from the Proxy history or type an address. Watch those runs there and **Advanced → Other scans**. Findings collect in **Findings** and Burp **Issues**.
7. **Advanced → Authorization Matrix**: review the colour-coded role × endpoint grid; export as CSV or HTML.
8. **Advanced → Copilot**: act on Opportunities, watch the hunter's budget meter / kill switch, ask endpoint-specific questions.

### Context menu *(v2.1 — menu-v5)*
```
AppSecHunter ▸
├─ Göreve ekle                     ← attach this request to the task conversation; sends nothing
├─ Hepsini Tara — Tam Otomatik     ← recommended; fires the campaign in background (one confirm)
├─ Tara — Sadece bu istek (hızlı)  ← AI playbook (+ deterministic scan if the heuristic layer is on)
├─ Add Session (rol ekle — opsiyonel) ← add a role for matrix accuracy
├─ Login isteği olarak kaydet      ← store this request as a login for session renewal
├─ Seçimi açıkla (AI)              ← only with text selected; what it is and whether it matters
└─ Bu isteği keşfet (AI)           ← attack surface + ranked test ideas to try in Repeater
```

The two AI items also appear on a **response** (right-click in the response view), and **Bu bulguyu incele (AI)** appears on a Burp Scanner issue. These three are read-only, like Burp AI's Explainer / Explore: they send nothing to the target. The answer opens in the **Copilot** tab, where you can ask follow-up questions about the same item. Credentials in the surrounding request and response are redacted before the prompt is built; the text you selected is kept, and a selected JWT is decoded locally so the model can read its claims.

### AI agent control (Burp AI style)

**Settings → AI agent control** decides how far the agent goes without asking. The scope check and the request guard (no other virtual host, no method override, read-only unless the test-environment consent is given) apply in every mode; the mode only decides what happens to a request they allow.

| Mode | What it does |
|---|---|
| **Manual** | Every request the agent wants to send is shown to you first. |
| **Smart** *(default)* | Reads (GET, HEAD, OPTIONS with no method override) go out at once; anything that can change state is shown to you first. |
| **Autonomous** | Every request the guard and the scope allow goes out at once. |

- **Per-tool approval**: the send-request and replay-as-session tools can each follow the mode, always ask, send without asking, or be switched off.
- **Effort**: low, medium or high scales the agent's step budget (half, the same, or twice the max-steps setting).
- **The approval dialog** shows the method, target, host, tool, why the agent wants it and the raw request, with **Send**, **Send all in this run**, **Deny** and **Stop the run**. Prompts from parallel agents come one at a time.
- **Visible in Burp**: requests from an agent run you started are added to the site map with an `AppSec Hunter agent: …` comment and a cyan highlight, so you can send them to Repeater. Turn it off with the site-map checkbox.
- The background hunter never asks: nobody is watching it, so a request that would need approval is not sent. In Manual mode it therefore sends nothing; in Smart and Autonomous it stays read-only, as before.

### Agent skills

A skill is a Markdown file that tells the agent how to hunt one class of flaw on an endpoint. The router picks the skills that fit each request, so a GraphQL skill only runs on GraphQL traffic.

| Skill | Runs on | Highlights |
|---|---|---|
| Access control / IDOR | ids in the path or parameters | ownership oracle, cross-account replay |
| BOLA (multi-session) | ids, with two or more saved identities | replays as each saved session |
| Business logic | write requests with a body, price/quantity fields | negative and boundary values, workflow skips |
| Authentication & JWT | a real JWT in the request | alg/kid/claim tampering |
| Mass assignment | write requests with a body | hidden role/owner fields |
| **API security** | signed-in API requests | admin functions, excessive data, old versions, content-type switching |
| **Cache deception** | cacheable, signed-in reads | path and extension tricks, dropped cookies |
| Multi-step chain | a few seed endpoints | chained flows |
| **SSRF** | URL-like parameters | Burp Collaborator payloads and polling when available (Burp Pro) |
| **GraphQL** | GraphQL paths or bodies | introspection, field suggestions, object-level access, batching |
| **OAuth / OpenID** | `/oauth`, `/authorize`, `redirect_uri`, `client_id`… | redirect_uri tricks, missing state/PKCE, code reuse |
| **File upload** | `multipart/form-data` | extension/content-type checks, stored XSS via SVG/HTML, path traversal in names |
| **Race condition** | write requests | `send_burst`: up to 10 copies released together, compared by status and length |

- **Your own skills**: **Settings → Agent skills → Load my own skills from a folder**. Every `.md` file there is a skill; one with the same `id` replaces the bundled one. **Create an example skill** writes an editable `my-skill.md` template. The format and the `when:` signals are in [docs/skills.md](docs/skills.md).
- Skills that need a state-changing request (file upload, race condition, or any skill whose `when:` names `write` or `multipart`) are left out of read-only runs, such as the background hunter.
- `send_burst` goes through the same scope check, request guard and approval as a single request; in Smart mode a burst of POSTs asks once, showing the copy count.

---

## 🖥️ Tabs

| Tab | Description |
|-----|-------------|
| **Task** | The conversation with the agent: tasks on the left, what was said and done in the middle, approvals and findings inline |
| **Findings** | Global de-duplicated findings list; needs-review leads flagged; reproduction note, evidence bundle, SARIF export, false-positive marking |
| **Advanced → Full scan** | The step-by-step automatic scan: crawl, surface, matrix, access, agent |
| **Advanced → Other scans** | Per-run view of the right-click scans: stages, Active Tests table, request/response preview |
| **Advanced → Authorization Matrix** | Role × endpoint colour-coded grid; CSV/HTML export; **🔐 Login Profilleri** button (fresh-session login profiles) |
| **Advanced → Copilot** | Ambient Opportunities feed, context-aware chat, hunter kill switch + budget meter |
| **Settings** | AI provider, Detection Engine, Ambient Copilot, Authorization Matrix configuration |

---

## 🔧 Configuration

**API**
- Provider: **Hosted API** (`hosted` — cloud or self-hosted endpoint + API key, presets below) · **Local LLM** (`local` — Ollama / LM Studio / llama.cpp / vLLM / LiteLLM, no key; plain `http://localhost` allowed) · **Enterprise Gateway** (`gateway` — OAuth token-exchange, advanced).

**Supported providers (bring your own key or your own model)**

| Preset | Request format | Key header | Default base URL |
|---|---|---|---|
| OpenAI | Chat Completions | `Authorization: Bearer` | `https://api.openai.com/v1` |
| Anthropic (Claude) | native Messages API | `x-api-key` | `https://api.anthropic.com/v1` |
| Google Gemini | OpenAI-compatible | `Authorization: Bearer` | `https://generativelanguage.googleapis.com/v1beta/openai` |
| Azure OpenAI | Chat Completions | `api-key` | `https://YOUR-RESOURCE.openai.azure.com/openai/v1` |
| OpenRouter | OpenAI-compatible | `Authorization: Bearer` | `https://openrouter.ai/api/v1` |
| Mistral · DeepSeek · Groq · Together · xAI | OpenAI-compatible | `Authorization: Bearer` | provider's `/v1` |
| LiteLLM proxy · vLLM server | OpenAI-compatible | optional Bearer | `http://localhost:4000/v1` · `http://localhost:8000/v1` |
| Custom | OpenAI-compatible | optional Bearer | anything you type |
| **Local**: Ollama · LM Studio · llama.cpp · vLLM · LiteLLM | OpenAI-compatible | none | `localhost` |

Every provider returns the same internal shape, so all features (agent, playbooks, chat, triage) work the same on each. Newer OpenAI models that reject `max_tokens` or a custom `temperature` are handled automatically (the client switches to `max_completion_tokens` / default temperature after the first 400 and remembers it). To reach any other vendor (Bedrock, Vertex, Cohere…), run a [LiteLLM](https://github.com/BerriAI/litellm) proxy and pick the LiteLLM preset.

**Secret masking (cloud providers)** — when on (default), `Authorization` / `Cookie` / API-key header values, JWTs, API keys, Turkish national ID numbers, TR IBANs and Luhn-valid card numbers are replaced with stable placeholders like `[[REDACTED_JWT_1]]` before the prompt leaves your machine, and put back into the model's answer (so an agent step that replays a header still sends the real value to the target). Local LLM and Enterprise Gateway calls are not masked.

**Detection Engine** (Settings → Detection Engine)
- **Fast model** (optional separate small/fast model) + engine max tokens (default 512).
- **Rate limiting** — `maxRequestsPerMinute` (default **100**), `maxRequestsPerSecond` (default **3**), **parallel probes** (default **2**), **agent concurrency** (default **2**). These are the WAF/FW knobs (see [WAF/FW evasion](#-waffw-evasion-min-istek-maks-bulgu)).
- **Max endpoints** per Whole Site + History scan (default 40).
- **AI-only by default** — `heuristicScanEnabled = false` (no deterministic OWASP-module barrage) and `contentDiscoveryEnabled = false` (no path discovery, no AI-proposed endpoint probing). `contentDiscoveryEnabled` has no UI switch yet. The matrix runs regardless; cross-owner BOLA and the IDOR pass run with AI configured.
- **When the heuristic layer *is* on, all modules are always-on** *(2026-06-25)* — the per-module checkboxes, the **intrusive** tests (Brute Force / File Upload / Active SSRF / Command-timing), the **deep-AI pass**, and the old **Safe / Balanced / Aggressive** mode buttons were removed; intrusive tests are gated only by the per-scan confirmation dialog.

**Authorization Matrix** — there is no separate settings section. Roles are harvested automatically; login profiles are managed from the **Yetki Matrisi** tab; state-changing replays are governed by the per-scan test-environment consent.

**🛰️ Ambient Security Copilot** (Settings → Detection Engine → Ambient card)
- Passive triage, the autonomous hunter, **scope-only** and the **shared rate limiter** are **always-on** *(2026-06-25)* — their on/off checkboxes were removed. Stop the hunter at runtime from the **Copilot panel kill switch**.
- **Opportunity min score** (default 35), **concurrency**, **token budget**, **time budget** (minutes; both budgets default to 0 = unlimited), and **playbook router mode** (`all` / `heuristic` / `ai`) remain tunable here.
- **Skills (playbooks)**: the bundled set ships in the jar; load your own from a folder in **Settings → Agent skills** (see [docs/skills.md](docs/skills.md)).

---

## 📁 Project structure (key files)

```
src/main/java/burp/
├── BurpExtender.java            # entry point, tabs, context menu
├── ScanManager.java             # orchestration (fast / staged / site / history / auth-matrix), AI adjudication
├── AiApiClient.java             # OpenAI-compatible AI client (hosted / local / gateway)
├── Settings.java / SettingsPanel.java / SettingsManager.java
├── SecretsProvider.java         # env → ~/.appsechunter/secrets.json → jar-bundled /secrets.json
├── FindingsPanel.java / DetectionRunView.java
├── ChatPanel.java               # Task tab: the conversation screen
├── TaskPanel.java               # Advanced → Full scan
├── AssistantPanel.java          # Copilot surface (Opportunities + context chat + hunter controls)
├── MultiSessionTester.java      # session store + replayAs (header + body-carried tokens)
├── Finding.java / CustomScanIssue.java / DatabaseManager.java
│
├── chat/                        # Conversation (agent loop), BurpChatEnv (its tools), TaskKeeper (encrypted storage)
├── task/                        # the step-by-step scan: ScanTask, ScanStepExecutor, TaskGate, TaskBoard
├── session/                     # CredentialStore (AES-GCM, macOS Keychain), SessionKeeper
│
├── authz/                       # Authorization Matrix + Scenario BOLA + login profiles
│   ├── AuthMatrixPanel.java     #   colour-coded Yetki Matrisi tab + CSV/HTML export + Login Profilleri button
│   ├── AuthMatrixEngine.java    #   role × endpoint replay orchestration
│   ├── AccessOracle.java        #   V1/V2/V3 verdict rules
│   ├── OwnershipOracle.java     #   NEW — public/own-data discriminators (kills the 2 big IDOR FPs)
│   ├── SessionHarvester.java    #   auto-discover roles from proxy history (403 = authed-but-forbidden)
│   ├── AccessModel.java         #   ground-truth object-ownership map (+ nested-JSON ids)
│   ├── AccessModelBuilder.java  #   history pass + silent active discovery
│   ├── ScenarioAccessTester.java#   cross-owner replay + AI judge + neg-control + write-IDOR (PUT/PATCH oracle)
│   ├── LoginProfilesDialog.java #   login-profiles popup — capture wizard, {user}/{pass} field pickers, copy, search
│   ├── LoginProfileBuilder.java #   pure-logic: draft profile, field mapping, token JSON-path + body-carried detect
│   └── LoginManager.java        #   mints fresh sessions per scan; rich test diagnostics
│
├── spec/
│   └── SyntheticHttpRequestResponse.java  # a request/response built by the tool (fresh-session replays)
│
├── ai/                          # AI adjudication layer
│   ├── AIFalsePositiveFilter.java  # reused as adjudicator for all findings + matrix cells
│   ├── AITestingAgent.java
│   ├── AIContextAnalyzer.java
│   └── ContextInfo.java
│
├── scan/                        # Fast deterministic engine (opt-in heuristic layer)
│   ├── ActiveScanEngine.java
│   ├── TestSink.java / Baseline.java / Signals.java / Probe.java / RequestKit.java
│   ├── JsonIds.java             #   NEW — nested/array JSON id extraction for IDOR/BOLA
│   ├── EndpointKey.java         #   endpoint-template dedup (collapse id-variants)
│   ├── MethodPolicy.java        #   the one rule for which HTTP methods an engine may send
│   ├── ReplayVerifier.java      #   reproducibility re-check of a finding's evidence bundle
│   ├── ScanMarker.java / TaggingCallbacks.java  # identifying header on this extension's own requests
│   └── modules/                 #   (InjectionModule + GraphQL removed — Burp covers SQLi/XSS)
│       ├── IdorModule.java          # ownership-aware + nested-JSON + AI body-diff
│       ├── AccessControlModule.java
│       ├── CaptchaBypassModule.java
│       ├── MisconfigModule.java
│       ├── SsrfRedirectModule.java
│       ├── BruteForceModule.java    # + B06 success-detection
│       ├── FileUploadModule.java
│       ├── ErrorForcingModule.java  # B01
│       ├── HttpMethodModule.java    # B02
│       ├── TransportModule.java     # B03
│       ├── ContentDiscoveryModule.java  # B04 (dir-scan; off by default)
│       └── ParamGuessModule.java    # B05
│
├── ambient/                     # Ambient Copilot
│   ├── AmbientCoordinator.java / PassiveTriage.java / TargetModel.java
│   ├── OpportunityQueue.java / Opportunity.java
│   ├── SiteAgentOrchestrator.java / BackgroundHunter.java
│
├── engine/                      # AgentPentestEngine (ReAct) + SharedRateLimiter (global WAF/FW funnel) + RunControl (stop signal)
├── report/                      # ReproStep/ReproExporter (curl, HAR), Standards (CVSS/OWASP/WSTG), SarifWriter, DOCX report
├── recon/                       # AiEndpointDiscoverer (behind contentDiscoveryEnabled), AiFrameworkProbe, JsAnalyzer/JsSurfaceScanner, SessionCrawler
├── i18n/                        # I18n catalog (800+ keys, TR/EN) + I18nUI + Glyphs
├── playbook/                    # Playbook, PlaybookLibrary, PlaybookRouter (+ resources/playbooks/*.md)
└── PoCGenerator.java (reproduction note) / FilterEngine.java / ColorScheme.java

src/main/resources/
├── secrets.json                 # OPTIONAL (gitignored); packaged only with -PbundleSecrets=true
└── playbooks/*.md               # editable agentic playbooks
```

---

## 📝 Changelog

### v2.3 (2026-12-28) — Saved accounts stay on their own site · start from an address

**Security**
- **A saved account is used on its own site only.** Before, every login profile and saved session was used for whatever target was being scanned: accounts of one site were signed in, and their session headers sent, during a scan of another. Each account now belongs to the host it signs in to (a session added from a request, to that request's host). Anything else is left out, with a note, and every path that puts a session on a request refuses a foreign host.
- **Using an account elsewhere needs your yes**, for example when `login.example.com` signs in for `api.example.com`. The full scan asks at the start when the target has no account of its own; in a task the agent can ask with a card (`use_accounts`) that names the accounts, their site and the target. The permission is for that host only and ends when the extension is reloaded. The background hunter never asks and never uses such accounts without it.
- **Stop now also ends signing in and the session checks.** Before, the remaining logins and one check per identity still went out.
- The approval card of a built-in check names the accounts that sign in and those that are left out.

**Task and full scan**
- **Task: you can see whether it is working.** A line above the message box says which step it is on, whether the model or a tool is running and for how long, that it waits for your approval, or that it is done, with the time taken and the model's share of it. When it stops at the step limit, or because its searches keep finding nothing, there is a **Go on** button.
- **Task: fewer wasted steps.** An answer that only announces something ("I am listing the endpoints") no longer ends the turn. A search for a path Burp has never seen now says how to request it, and searches that keep finding nothing end with a summary. Crawl results list the endpoints themselves and name the site's other hosts, such as the one with the sign-in. Images, fonts and styles are left out of the lists.
- **Task: steps and times are logged** to `~/.appsechunter/logs`: tool, address without the query, outcome and duration, but no search texts, no identities and nothing that was said or received.
- **Task: start without any Proxy traffic.** Name the site in your message ("test example.com") and it becomes the task's target. The agent can fetch the first page itself with the new `open` tool: one plain GET, no session. If the host is outside Burp's scope, the approval card shows the request and says that approving also adds the host to the scope. The built-in checks can start from that page.
- **Task: it carries on after you browse.** A running task without a target no longer turns to whichever host was captured last (often an analytics server). With each message the agent gets a fresh count of the target's captured traffic, so an earlier "nothing found" does not stand. Hosts outside the scope that do not belong to the target's site are counted, not named, in that note.
- **Full scan: type the target.** The target field is a list and a text field in one: pick a captured host, or type an address that has no Proxy traffic yet (`example.com`, `example.com:8443` or a full http/https URL). Choosing it sends nothing. An address outside Burp's scope is added to the scope only after you confirm it on start, because the crawl, JavaScript and agent steps never send to a host that is out of scope.
- A refresh of the target list keeps the target you picked.

### v2.2 (2026-12-25) — Task conversation · tasks that survive a restart · JavaScript analysis

**Security**
- **Enterprise Gateway now verifies the server certificate.** Before, verification was always skipped, so anyone able to intercept the connection could read the user name, password and client secret. If your gateway or token server uses an internal CA, add that CA to the trust store of the Java that runs Burp; until then the connection is refused, nothing is sent, and the error names the file.
- **Hostile text can no longer keep the scanner busy.** Reading a model reply, a `Server` header or a progress line now takes time proportional to its length. A reply with more than 500 broken JSON objects gives needs-review instead of a verdict.

**Task tab: a conversation with an agent that has tools**
- The **Task** tab is now an ongoing conversation (`burp.chat`, `ChatPanel`). You say what you want; the agent reads the site map and Proxy history, sends changed requests, replays them as another saved identity, compares responses, starts the built-in checks (signed-in crawl, JavaScript analysis, identities, authorization matrix, cross-account access), opens requests in Repeater and files findings.
- Several tasks side by side. Write while the agent works: messages queue, **Run now** moves on to one, **Stop** keeps the task open. `/goal` keeps it working until a result is reached; `/` also lists the skills. **Add to task** in the right-click menu attaches a request.
- **Approvals show the exact request that will be sent**: approve, approve for this task, reject, or reject and say what to do instead. Adding a host to the scope, sending an identity's credentials to a new host, and changing data on a host that is not the task's target are asked in every mode.
- A finding can only rest on responses the agent obtained and compared itself. It is shown as verified only with independent proof, otherwise as needs-review.
- The former step-by-step scan is under **Advanced → Full scan**, with one start card (target, mode, plan) instead of up to three dialogs.

**Tasks survive a Burp restart**
- Conversation, findings, evidence, goal and queued messages come back per Burp project (`TaskKeeper`). Nothing runs by itself after a restart, and the test-environment box and earlier approvals are deliberately not restored.
- Files are AES-256-GCM encrypted under `~/.appsechunter/tasks`, with the key in the macOS Keychain. With no key (including on other systems) or no readable project name, nothing is written and the screen says so. A task unused for 90 days is deleted.
- Kept traffic is limited to 2 MB per message and 8 MB per task. Temporary projects share one list, because Burp gives them all the same name.

**Discovery**
- **JavaScript analysis** (`JsAnalyzer`, `JsSurfaceScanner`): API endpoints, hardcoded secrets (masked, the value is never stored), internal hosts and source maps. At most 10 GETs for source maps and 30 read-only GETs to confirm endpoints; confirmed ones join the site map and are tested by the later steps.
- **Signed-in crawl** (`SessionCrawler`): a read-only walk per saved identity, same host only, at most 60 pages; links that look like an action or a logout are never followed.

**Skills**
- New **API security** and **web cache deception** skills; deeper IDOR, business logic, JWT, mass assignment and GraphQL skills. `send_request` can change up to three more things in the same request (`also`).

**Fixed (detection)**
- Replaying a request without a body as another identity lost the blank line after the headers, so the replay hung until the timeout. Bodies are now passed through byte for byte.
- A saved login is used only for the identity it was saved for; before, one account could end up compared with itself.
- Endpoints whose object id starts with digits such as `500` or `404` were silently left out of access-control checks. Sub-resources of an object (`/accounts/{id}/transactions`) are now tested as well.
- The authorization matrix judges the response the unauthorized identity received, and reports one finding per route instead of one per account of the same role.
- "Verified" needs a deterministic check: the model's word alone, or a model that could not be reached, gives needs-review.
- Local "thinking" models no longer spend the whole reply on reasoning and return nothing (Settings can turn reasoning back on).

**Fixed (safety)**
- Logout requests are never replayed, and `X-Original-URL` / `X-Rewrite-URL` values pass the same host and logout checks as the request line.
- Pausing the background hunter now also interrupts the hunt already running.

#### Also new in v2.2: provider layer, agent control and skills

**Added**
- **Anthropic (Claude) native support** through the Messages API (`x-api-key`, system prompt as a top-level field, thinking blocks dropped, `refusal` surfaced as an error).
- **Provider presets**: OpenAI, Anthropic, Google Gemini, Azure OpenAI, OpenRouter, Mistral, DeepSeek, Groq, Together, xAI, LiteLLM proxy, vLLM server, Custom; local presets now include vLLM and LiteLLM. The chosen preset is saved and decides the request format and key header.
- **Secret masking before cloud calls** (on by default): auth/cookie header values, JWTs, API keys, Turkish national IDs, TR IBANs and Luhn-valid card numbers become stable placeholders and are restored in the answer.
- Automatic fallback for newer OpenAI models that reject `max_tokens` or a custom `temperature`.
- Gateway URL and token URL fields in Settings; `gatewayApiUrl`, `gatewayTokenUrl`, `gatewayModel`, `gatewayEndpointCode` in `secrets.json` / `APPSEC_GW_*` env vars.

**Changed**
- Enterprise gateway: the token URL, model and payload envelope are no longer hardcoded. The envelope is only used when `gatewayEndpointCode` is set.
- The model list refresh in Settings no longer changes the live client before Save.

**Added (Burp AI style entry points)**
- **Explain selection**, **Explore this request** and **Explore this issue** in the right-click menu (request, response and Scanner issue). Read-only; the answer opens in the Copilot tab with follow-up questions (`burp.llm.ExplorePrompts`, `AssistantPanel.startTask`).

**Added (AI agent control)**
- **Control modes** Manual, Smart (default) and Autonomous, with **per-tool approval** for send-request and replay-as-session and an **effort level** that scales the step budget (`burp.engine.AgentControl`).
- **Approval dialog** with Send, Send all in this run, Deny and Stop the run (`AgentApprovalDialog`). The guard's decision now says whether a request is read-only (`AgentRequestGuard.Decision.readOnly`), counting method overrides.
- **Agent requests in the site map**, with a comment and highlight, for runs you start.

**Changed (AI agent control)**
- With the default Smart mode, an agent run you start asks before a request that can change state; before, it sent it without asking. Choose Autonomous for the old behaviour.

**Added (agent skills)**
- **Five new skills**: SSRF, GraphQL, OAuth/OpenID, file upload and race condition, each routed by request signals.
- **`when:` line** in a skill's front matter (`jwt`, `id`, `body`, `econ`, `write`, `url-param`, `graphql`, `multipart`, `oauth`, `auth`, `any`) decides where it runs; the router's signal detection is now a pure, tested function (`PlaybookRouter.computeSignals`).
- **Agent tools** `send_burst` (concurrent copies for race conditions), `oob_payload` and `oob_check` (Burp Collaborator, when the edition has it).
- **Settings → Agent skills**: load your own skills from a folder and create an example skill; [docs/skills.md](docs/skills.md) documents the format.

**Changed (agent skills)**
- Read-only runs skip skills that need state-changing requests instead of spending model calls on requests that would be refused.

**Added (benchmark and launch)**
- **Juice Shop benchmark kit**: `benchmark/juice-shop/docker-compose.yml`, a 13-entry ground truth tied to Juice Shop's own challenges and routes, and `benchmark/score.py`, which scores a SARIF export (recall, precision, severity accuracy, fabricated critical). Steps in [docs/benchmark.md](docs/benchmark.md).
- README section comparing the approach with Burp AT, and a [demo recording plan](docs/demo-plan.md).

---

### 2026-11 — Evidence output · full audit · fix cycle

**Added**
- **Reproduction bundle** on IDOR/BOLA findings — the ordered proof transactions (owner / attack / control), exportable to Repeater, `curl` or HAR (`burp.report.ReproStep`, `ReproExporter`).
- **Standards tags + SARIF** — CVSS 3.1 vector, OWASP API Top-10 (2023) and WSTG id per finding; SARIF 2.1.0 export (`Standards`, `SarifWriter`).
- **Scan marker** — an identifying header on this extension's own requests (`ScanMarker`, `TaggingCallbacks`).
- **AI-framework fingerprint** — Langflow / Flowise / LangServe / Ollama, with plain GETs only (`AiFrameworkProbe`).
- **Agent** — per-class technique notes in the system prompt (`AttackTechniques`); a pre-flight gate that skips dead or blocked endpoints before any request or LLM call.
- **Reproducibility check** — a finding's evidence bundle is re-sent before it is reported as confirmed (`ReplayVerifier`); results that do not reproduce are surfaced as needs-review.

**Removed**
- Features that could not work as shipped: the chain-attack engine and the AI workflow analyzer (their requests were malformed, and repaired as written they would have replayed captured POSTs), the OpenAPI importer (never wired), the Mass Assignment module (disabled, no switch), guided mode (never called), and two dead scan paths with the path wordlist and parameter-mining probes only they used.
- The PoC generator's generic attack templates and its "exploit" prompt. "Generate PoC" now produces a reproduction note from the recorded requests, with credentials stripped.
- Thirteen documents describing versions 1.x–3.0 of a UI that no longer exists.

**Fixed (audit of the whole code base)**
- *Safety*: read-only mode is read-only (`MethodPolicy`); a DELETE is never replayed; Copilot actions use the same consent as the menu; `contentDiscoveryEnabled` is honoured; the settings panel no longer repoints the AI client at the hosted endpoint; credentials are redacted from the Copilot / PoC / workflow prompts; `secrets.json` is no longer packaged by default.
- *Detection*: a 403 is not a WAF signal; the access-control gate distinguishes id-swap from session-swap (the matrix refuted its own true positives); cross-owner findings require proof of two different accounts (an account reading its own data was reported as confirmed BOLA); dead-session detection no longer matches healthy JSON; classification is locale-independent and matches whole words.
- *Earlier additions corrected*: the known-exploited list keeps only CISA-KEV-verified entries; the AI-framework probe states a vulnerability only for a confirmed affected version and no longer rates every fingerprint High.
- *UI / state*: findings panel list desync, loss on language switch, selection stealing; false positives stored as true positives; Stop reaches every engine; end-of-run summaries count surfaced findings; the background hunter no longer marks skipped endpoints "clean".
- *Agent / logins*: an agent finding needs evidence it produced and compared; failed logins are not retried in a loop; a multi-step login stops at the first failed step.

---

### 2026-06 → 2026-07 — Access-control focus · WAF-aware · banking login profiles

**Access-control depth (IDOR / BOLA / BAC)**
- `OwnershipOracle` — public-resource + own-data discriminators; anonymous public probe; **suppress-unless-confirmed**. Reports only a proven cross-owner leak (kills the two biggest IDOR FPs).
- `JsonIds` — nested/array JSON id extraction (`{"account":{"id":…}}`, `[{…}]`); byte-offset splice (no re-serialize). Wired into `IdorModule` (single-session) and `AccessModelBuilder` (cross-owner).
- **Write-IDOR** in `ScenarioAccessTester` — idempotent PUT/PATCH replay + status oracle → Critical/CONFIRMED (DELETE/POST excluded; consent-gated).
- Single-session endpoint-param IDOR now runs **always**, alongside cross-owner BOLA (was an either/or branch that 3 accounts skipped).
- `SessionHarvester`: **403 = authenticated-but-forbidden** (VALID), only 401 = expired — a 403 no longer collapses the matrix to anonymous.

**WAF/FW evasion ("min istek, maks bulgu")**
- One global `SharedRateLimiter` funnel; per-minute ceiling (default 100) + per-second smoothing + jitter; reactive per-host WAF circuit-breaker (`noteResult`/`isHostBlocked`), 25 s bounded send, slow-on-first-signal.
- Volume trimming: `InjectionModule` + GraphQL removed, `ParamGuess` 11→7, directory brute-forcing off by default, router `all`→`ai`. Defaults lowered: 100 req/min, 2 parallel probes, 2 agents.
- **SQLi & XSS checks removed** (Burp covers them); `heuristicScanEnabled=false` and `contentDiscoveryEnabled=false` by default → AI scan focuses on access control.
- Login sessions **minted once per campaign** (5-min guard on the shared `MultiSessionTester`): 3 accounts = 3 logins, not 9.

**Banking-grade login profiles**
- `{user}`/`{pass}` **field-mapping pickers** for complex JSON logins (immutable-rawBody re-derivation → switching a mapping never corrupts another field, e.g. the app-channel `ExtUPassword` secret).
- **Body-carried session** auto-config (`tokenBodyField`, e.g. Gateway `sessionToken`); **Copy** profile; **searchable** full-history picker; **OTP/STS login** warning; rich `LoginManager` test diagnostics (status, empty-vs-missing token, response preview) + `[LoginManager]` logs.

**Other**
- Bilingual UI (TR/EN, `burp.i18n`); `SecretsProvider` 3-layer resolution incl. jar-bundled `/secrets.json` for zero-config internal team distribution; run-lifecycle fix ("Close Finished" no longer closes running scans); per-run scan logs under `~/.appsechunter/logs/`.

---

### 2026-06-25 — Settings simplification (always-on) · Login Profiles → Auth Matrix tab

**Always-on modules (toggles removed)**
- Removed the entire Detection-Engine checkbox block from Settings: the OWASP **module toggles** (IDOR / Access Control / Injection / Misconfig / SSRF / CAPTCHA), the **intrusive** tests (brute force / file upload / active SSRF / command-timing), the **deep-AI pass**, the **Agentic-focus** checkboxes, and the Ambient **on/off + hunter + scope-only + share-rate-limiter** checkboxes — plus the now-orphaned **Safe / Balanced / Aggressive** mode buttons.
- All of those features now **default ON** (`Settings.createDefault` / `loadFromJson`). Intrusive tests run on **every scan**, gated only by the per-scan confirmation dialog (`hasAnyIntrusiveEnabled`).
- The **autonomous background hunter auto-starts on extension load** (`ambientHunterEnabled` default-on; ambient flags use default-on, not force-on, so declining consent still persists). Stop it from the **Copilot panel kill switch**, not Settings.
- Settings → Detection Engine now keeps only: fast model, max tokens, parallelism, site-scan limit, and ambient min-score / concurrency / token-budget / time-budget / router-mode.

**Login Profiles moved to the Authorization Matrix tab**
- The whole *AI Pentester (agentic ReAct)* block — agent max-steps/model **and** login profiles (capture wizard + raw-JSON editor + Test) — left Settings and now lives in a popup opened from the **Yetki Matrisi** tab → **🔐 Login Profilleri** button.
- New self-contained `burp.authz.LoginProfilesDialog`: a profiles `JTable` (➕ Add / ✏️ Edit / 🗑️ Delete / 🔑 Test) with **⚙️ Advanced (JSON)** behind a toggle. Persists **directly** via `SettingsManager` (no Settings "Save" needed); wired through `AuthMatrixPanel.setLoginAccess(...)`. Settings shows only a pointer note (`settings.agent.movedNote`).
- Marker: `login-profiles-popup-v1`.

---

### v2.1 (2026-06-18) — Scenario-Based BOLA/IDOR · One-click "Hepsini Tara" · UI simplification

**Scenario-Based BOLA/IDOR (ground truth)**
- `AccessModel` / `AccessModelBuilder` — object-ownership map built from proxy history (HTTP 200 = owned) + silent active discovery to validate ownership (re-sends owned GETs, drops 401/403/404).
- `ScenarioAccessTester` — cross-owner replay (attacker A tries object owned by B≠A), negative control (invalid id), AI `judgeAccessControl` with three-way comparison. Finding: **BOLA (Ground-Truth)**. Cap: 80 tests.
- `ScanManager.runScenarioAccessHunt` — RECON (harvest → validate → build model → log summary) → EXECUTE → REPORT (deduped). GET-only unless `includeMutating` consented.
- `AgentPentestEngine.setAccessModel(model)` — injects full ownership map into agent context; ReAct agent drives provable cross-owner / multi-step scenarios via existing actions.
- `ScanManager.runAgenticAccessHunt` — harvest + validate → register sessions into `MultiSessionTester` → build model → run agentic driver. *(Later folded into `runScenarioAccessHunt`; the stand-alone method was removed in 2026-11.)*

**One-click "Hepsini Tara" (menu-v5)**
- Context menu consolidated to **3 items** in a single `AppSecHunter ▸` submenu: *Hepsini Tara*, *Sadece bu istek*, *Add Session*.
- `startEverything(seed)` fires the full campaign with one confirmation dialog: `runActiveScan` + `runPlaybookHunt` (AI) + `runSiteScan` + `runAutoAuthMatrix` always; `runSurfaceScan` + `runScenarioAccessHunt` + `runAgenticAccessHunt` only when AI configured.
- Scanner toolbar slimmed: **🚀 Hepsini Tara** + New Scan + Scan Domain + Close Tab. Removed: Quick Tests / Dynamic Tests / AI Autonomous (all ran the same generic scan internally).
- Build marker: `menu-v5-hepsini-tara` → `access-model-v1` → `agentic-driver-v1`.

---

### v2.0 (2026-06) — AI adjudication · Authorization Matrix · Report probes

**AI Adjudication**
- Every deterministic candidate finding is reviewed by the AI before reporting; refuted = FP-flagged and kept.
- `ScanManager.aiJudge` / `aiJudgeAll` reuse `AIFalsePositiveFilter` — zero extra infrastructure.
- AI-driven BOLA/IDOR: `IdorModule` captures baseline ↔ manipulated bodies; AI confirms cross-owner leakage (`judgeAccessControl`). Gate on `IdorModule` loosened so more candidates reach adjudication.
- Fail-open: AI unavailable → finding reported normally; scanning never blocked.

**Authorization Matrix (Yetki Matrisi)**
- New `burp/authz` package: role × endpoint access-control matrix on top of `MultiSessionTester.replayAs`.
- `SessionHarvester` auto-discovers roles from proxy history (no manual session setup needed).
- `AccessOracle` V1 (status diff) / V2 (body-length diff) / V3 (AI body diff) verdict rules.
- Colour-coded **Yetki Matrisi** tab + CSV/HTML export. `ScanManager.runAuthMatrix`.
- `OpenApiImporter` (`burp/spec`) parses OpenAPI 3.x specs → endpoint seed list. *(Never wired to the UI; removed in 2026-11.)*
- Mutating-method (POST/PUT/DELETE) consent dialog before replaying.

**Report-Reproduction Probes (B-series)**
- B01 `ErrorForcingModule` — triggers verbose error pages to surface stack traces and framework banners.
- B02 `HttpMethodModule` — tests non-standard verbs on every endpoint.
- B03 `TransportModule` — checks HTTP→HTTPS downgrade and HSTS absence.
- B04 `ContentDiscoveryModule` — probes common hidden paths and backup files.
- B05 `ParamGuessModule` — appends hidden parameters to reveal additional surfaces.
- B06 `BruteForceModule` (success-detection) — characterises responses to detect missing rate-limiting.
- B07–B08 raw-request escape hatch: `Probe.rawRequest` / `overrideService` + `RequestKit`.

**Other**
- Extension renamed **AppSecHunter**; tab caption updated; context menu relabeled.
- Background menu simplified to 2 actions (scan + unload); heavy work always runs in background threads.

---

### v1.3.7 (2026) — Fast engine + Ambient Copilot

- **Fast deterministic OWASP engine** (`burp.scan`) with 7 modules; AI removed from per-request hot loop (~10–15× faster).
- **Ambient Security Copilot**: passive LLM-free triage, Opportunities feed, autonomous background hunter with token/time/concurrency/rate budgets.
- **Playbook-driven agentic pentester**: `AgentPentestEngine` (ReAct) + `PlaybookRouter` + editable Markdown playbooks.
- **Local AI support** (Ollama / LM Studio / llama.cpp) alongside cloud.
- **Visual Detection tab** with per-run sub-tabs, live Active Tests table, counters, progress bar.
- **Single Findings view** with dedup, Burp Issues integration, learning loop.
- **Security Assistant** chatbot; simplified 2-item context menu.

### v1.1.0 (2025)
- Chain Attack engine, business-logic testing, thread-safety improvements. *(The chain engine was removed in 2026-11.)*

### v1.0.0 (2024)
- Initial AI-powered scanning release.

---

## 🔐 Security & privacy
- With a **local model**, AI calls go only to the local endpoint you configured.
- With a hosted provider, prompts contain request/response excerpts from the target. Credentials (cookies, bearer tokens, API keys, passwords) are stripped from the Copilot, PoC and workflow prompts; in every other prompt, the agent's included, **Mask secrets before sending to the cloud** replaces them with placeholders. Local and Enterprise Gateway calls are not masked.
- Task conversations are stored encrypted under `~/.appsechunter/tasks` (key in the macOS Keychain) and deleted after 90 days without use.
- Scan results are stored locally in SQLite (`~/.burp_ai_scanner.db`, one file for all engagements); API keys and login profiles are kept in Burp's preferences in plain text.
- Every request this extension sends carries an identifying header (`X-AppSecHunter-Scan`, switchable in Settings) so the target's defenders can tell authorized test traffic from an attack.
- Only run active scans against authorized targets.

---

## 📜 License
MIT License — © Zahid Eroglu. See [LICENSE](LICENSE).

## 👨‍💻 Author
**Zahid Eroglu**

---

<div align="center">

**Made with ❤️ by Zahid Eroglu** — if this helps you, consider a ⭐

</div>
