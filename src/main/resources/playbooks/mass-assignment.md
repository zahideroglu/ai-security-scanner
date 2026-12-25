---
id: mass-assignment
title: Mass Assignment / Auto-Binding
vulnClass: Broken Access Control
focusKey: businessLogic
severityHint: High
requiresSessions: false
---
# OBJECTIVE
Prove the endpoint binds request fields straight onto a server object, so adding a
field the client should never control (`role`, `isAdmin`, `isVerified`, `price`,
`balance`, `accountId`, `verified`) silently elevates privilege or alters protected
state. Scanners send known payloads; they don't reason about which fields are off-limits.

# WHAT TO INSPECT
- Write endpoints (POST/PUT/PATCH) that accept a JSON/body object (register, profile
  update, create resource).
- The fields the legitimate request sends, and the fields the BASELINE RESPONSE returns
  for the same object. Fields that come back in the response but are not sent in the
  request (`status`, `role`, `isApproved`, `balance`, `createdBy`, `ownerId`, `internal*`)
  are the best candidates: the developer meant them to be read-only.
- Enum-looking values (`status: "draft"`): the higher-privilege value (`"approved"`) is
  the authorization question — who may set it?

# HUNTING HEURISTICS
1. Resend the baseline body PLUS one extra sensitive field — first the response-only
   fields you saw, then common ones (`"role":"admin"`, `"isAdmin":true`).
2. Read the response: is the extra field reflected with your value? If not visible, follow
   up with a read of the object (or a privileged action) to confirm it stuck.
3. Try nested shapes the binder may also accept: `{"user":{"role":"admin"}}`,
   `"roles":["admin"]`, `"role":{"name":"admin"}`.
4. Try `isVerified`/`verified`, `balance`/`credits`, `accountId`/`ownerId` similarly.
5. One extra field per request to keep the OBSERVATION unambiguous.

# EXAMPLE ACTION SEQUENCE
{"action":"note","thought":"POST /api/users body is {name,email,password}; the response also returns role:user. Inject role=admin."}
{"action":"send_request","thought":"Add a privileged field the client should not set.","location":"body","target":"","payload":"{\"name\":\"x\",\"email\":\"x@x.io\",\"password\":\"P@ss1\",\"role\":\"admin\"}","attack_type":"Mass assignment","description":"inject role=admin on create","save_as":"r1"}
{"action":"compare","thought":"Was role=admin accepted/reflected?","left":"r1","right":"baseline"}
{"action":"report_finding","type":"Broken Access Control","severity":"High","confidence":0.85,"description":"Mass assignment: the create-user endpoint binds a client-supplied role, allowing self-promotion to admin.","evidence":"r1 returned the created user with role=admin (baseline had role=user).","exploitation":"Register or update yourself as admin by adding role=admin to the body.","remediation":"Whitelist bindable fields server-side; never auto-bind role/privilege fields.","evidence_refs":["r1","baseline"]}

# PROOF CRITERIA
Report ONLY when the OBSERVATION shows the injected privileged field was ACCEPTED
(reflected in the object, or a subsequent privileged action succeeds). "No 400" alone is
not proof. If the field is ignored/stripped or rejected (400), the binding is safe.

# COMMON FALSE POSITIVES
- The field is echoed in the response but NOT actually persisted/authoritative.
- The server strips unknown fields (no change vs baseline).

# STAY IN LANE
Only add/alter fields the client should not own. No SQLi/XSS. No JWT forging. One
sensitive field at a time.
