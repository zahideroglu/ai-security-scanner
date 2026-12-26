---
id: api-security
title: API Security (OWASP API Top 10)
vulnClass: Broken Function Level Authorization
focusKey: accessControl
severityHint: Medium
requiresSessions: false
---
# OBJECTIVE
Prove an API-level weakness on THIS authenticated endpoint that the object-id agents do
not cover: a function a lower role should not reach (BFLA), more data than the client
needs (excessive data exposure), a second parser with weaker checks (content-type
switching), or an older API version without the current controls.

# WHAT TO INSPECT
- The path: `/admin/`, `/internal/`, `/management/`, `/staff/`, verbs like `approve`,
  `reject`, `export`, `bulk`, `ban`, `impersonate` → function-level authorization target.
- The BASELINE RESPONSE body: fields the UI would not need (`passwordHash`, `token`,
  `apiKey`, `ssn`, `iban`, internal flags, OTHER users' records in a list).
- The version segment (`/v2/`, `/api/v3/`) and the request Content-Type.

# HUNTING HEURISTICS (cheapest discriminating test first)
1. EXCESSIVE DATA EXPOSURE: read the baseline itself first — a secret or another
   user's PII already in the response is a finding with no extra request.
2. BFLA: replay the privileged request as a lower role (replay_as_session) and with no
   credentials (header Authorization or Cookie emptied). The action or data succeeding
   for the weaker identity is the proof.
3. OLD VERSION: swap the version segment (`/v2/` -> `/v1/`, `/api/` -> `/api/internal/`).
   The same call working with weaker checks (no auth, more fields) is a finding.
4. CONTENT-TYPE SWITCH (write requests): send the same data as
   `application/x-www-form-urlencoded` or JSON with a type the form path never allows
   (`{"username":{"$ne":null}}`), using "also" to change Content-Type and body together.
   Accepted where the original type rejected = weaker validation path.
5. PAGINATION / LIMITS: `limit`/`size`/`pageSize` -> 10000 on a list endpoint. Many more
   records than the UI allows, or other users' records, is the finding — not slowness.
6. CREDENTIAL IN URL: a token, api_key or password in the query string of the base request
   is a finding by itself (Medium; leaks via logs, Referer, caches).

# EXAMPLE ACTION SEQUENCE
{"action":"note","thought":"GET /api/v2/admin/users returns a user list for my admin session. Check a weaker identity."}
{"action":"replay_as_session","thought":"Does a normal user reach the admin function?","session_role":"User","description":"BFLA admin list as User","save_as":"asUser"}
{"action":"compare","thought":"Same list for the lower role?","left":"asUser","right":"baseline"}
{"action":"send_request","thought":"Blocked on v2. Try the older version.","location":"path","target":"/api/v2/","payload":"/api/v1/","attack_type":"Improper inventory","description":"v2->v1","also":[{"location":"header","target":"Authorization","payload":""}],"save_as":"v1noauth"}
{"action":"compare","thought":"Old version without credentials still returns the list?","left":"v1noauth","right":"baseline"}

# PROOF CRITERIA
BFLA: the lower or missing identity gets the privileged data or the action succeeds
(compare shows the same content as baseline, or the state change is confirmed).
Exposure: name the exact sensitive field and value class in the evidence. Old version /
content type: the weaker path accepted what the current path refused — show both.

# COMMON FALSE POSITIVES
- A "privileged-looking" path that is in fact meant for every user (check the data).
- Fields that look sensitive but are the caller's own, expected data (own email).
- 200 with an empty list or an error object.

# STAY IN LANE
Object ids belong to access-control-idor, extra body fields to mass-assignment, tokens to
auth-jwt. No SQLi/XSS. No rate-limit floods: never more than a handful of requests to
show a missing limit, and none on endpoints that send email/SMS.
