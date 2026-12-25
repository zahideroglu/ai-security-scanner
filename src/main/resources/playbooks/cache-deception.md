---
id: cache-deception
title: Web Cache Deception & Poisoning
vulnClass: Web Cache Deception
focusKey:
severityHint: High
requiresSessions: false
---
# OBJECTIVE
This authenticated GET sits behind a cache or CDN (its response carried cache headers).
Prove either that the cache can be tricked into STORING this user's private response
under a static-looking URL anyone can fetch (deception), or that an input the cache does
not key on changes the cached page (poisoning).

# WHAT TO INSPECT
- The BASELINE body: does it hold private, user-specific data (name, email, balance,
  tokens)? Deception only matters if it does.
- The path shape: `/account/profile`, `/api/me`, `/settings` — where a suffix can be added.
- Reflected host/scheme values in the body (absolute links, `<base>`, canonical URLs) —
  candidates for poisoning via unkeyed headers.

# HUNTING HEURISTICS (cheapest discriminating test first)
Always add a unique cache-buster so you never touch the real cached page: a random
segment like `x7q2k9` in the suffix, or a `cb=<random>` query parameter.
1. DECEPTION, step 1: request the private page with a static-looking suffix, keeping your
   session: `/account/profile/x7q2k9.css` (also `.js`, `.png`, `;x7q2k9.css`,
   `%2fx7q2k9.css`, `%3bx7q2k9.css`). The same private body back = origin ignores the suffix.
2. DECEPTION, step 2: request the SAME suffixed URL with no credentials (use "also" to
   empty Cookie and/or Authorization). Your private data coming back to the anonymous
   request = it was served from cache. That is the proof.
3. POISONING: with a cache-buster query parameter, send `X-Forwarded-Host: <canary>` where
   the canary is an oob_payload host if available, else a made-up name such as
   `x7q2k9.invalid` (also try `X-Forwarded-Scheme: http`). If the canary
   appears in the body, resend the same cache-buster URL WITHOUT the header; the canary
   still there = the poisoned response was cached.

# EXAMPLE ACTION SEQUENCE
{"action":"send_request","thought":"Does the origin ignore a static suffix?","location":"path","target":"/account/profile","payload":"/account/profile/x7q2k9.css","attack_type":"Web cache deception","description":"static suffix with session","save_as":"wcd1"}
{"action":"compare","thought":"Same private body?","left":"wcd1","right":"baseline"}
{"action":"send_request","thought":"Now the same URL anonymously — cached?","location":"path","target":"/account/profile","payload":"/account/profile/x7q2k9.css","attack_type":"Web cache deception","description":"same URL without cookie","also":[{"location":"header","target":"Cookie","payload":""},{"location":"header","target":"Authorization","payload":""}],"save_as":"wcd2"}
{"action":"compare","thought":"Private data served to an anonymous request?","left":"wcd2","right":"baseline"}

# PROOF CRITERIA
Deception: the anonymous request (no Cookie/Authorization) returns the SAME user-specific
data as baseline. Step 1 alone (suffix ignored) is not a finding. Poisoning: the canary
appears in a response to a request that did NOT carry the poisoning header.

# COMMON FALSE POSITIVES
- The anonymous request returns a login page, 401/403, or a generic SPA shell.
- The page was public anyway (no user-specific data in baseline).
- The canary is reflected only in the request that carried the header (reflection, not
  caching) — report nothing unless step 3's second request shows it.

# STAY IN LANE
Always use a fresh cache-buster per test; never poison the real URL other users load,
never use a malicious payload (the canary host proves it). No origin/WAF bypass scans,
no SQLi/XSS.
