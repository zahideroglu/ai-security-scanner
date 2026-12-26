---
id: graphql
title: GraphQL Authorization & Exposure
vulnClass: GraphQL Misconfiguration
focusKey:
severityHint: Medium
requiresSessions: false
when: graphql
---
# OBJECTIVE
Prove a GraphQL-specific weakness on THIS endpoint: schema exposed by introspection,
a field or object readable without the right identity, or a query that bypasses
per-object authorization. Burp's scanner does not reason about the schema; you do.

# WHAT TO INSPECT
- The operation in the base request: query or mutation, its name, variables, and which
  object ids appear (`id`, `userId`, `orderId` …).
- Whether the endpoint takes GET (`?query=`) or POST JSON (`{"query": …}`).
- Error messages: field suggestions ("Did you mean …") leak the schema even when
  introspection is off.

# HUNTING HEURISTICS (cheapest discriminating test first)
1. INTROSPECTION: send `{__schema{queryType{name} mutationType{name} types{name fields{name}}}}`
   as the query (location=body, target is the original query string, or location=param
   target=query for GET). A schema in the response is a finding on production.
2. FIELD SUGGESTION: query a misspelled field (`{usr{id}}`); suggestions reveal names.
   Then guess common roots: `users`, `accounts`, `admin`, `internal`, `config`, `viewer`.
3. OBJECT AUTHORIZATION: change the id variable to another object's id (one you saw in
   traffic or one off by one). Another user's data returned = BOLA through GraphQL.
   Resolvers are authorized separately — an object refused through one query may be
   reachable through a nested field of another (`order{owner{email}}`).
4. FIELD-LEVEL AUTHORIZATION: add sensitive fields to the same object (`email`, `role`,
   `isAdmin`, `passwordHash`, `apiKey`, `ssn`) if introspection or suggestions showed them.
5. BATCHING: an array of the same operation, or aliases (`a:login(…) b:login(…)`),
   shows whether rate limits apply per request or per operation. Report only when it
   bypasses a limit you observed, or lets one request enumerate many objects.
6. CONTENT TYPE: the same query as GET `?query=` or as `application/x-www-form-urlencoded`
   — if accepted, note it (CSRF on mutations becomes possible).

# EXAMPLE ACTION SEQUENCE
{"action":"send_request","thought":"Is introspection enabled? Replace the query.","location":"body","target":"query Me { me { id name } }","payload":"{__schema{queryType{name} types{name}}}","attack_type":"GraphQL introspection","description":"introspection","save_as":"intro"}
{"action":"compare","thought":"Schema returned?","left":"intro","right":"baseline"}

# PROOF CRITERIA
Report introspection only when the response contains schema types. Report BOLA only
when another object's data comes back under the same identity, shown by compare.
Report a hidden field only when its value is returned to an identity that should not
see it.

# COMMON FALSE POSITIVES
- Introspection on a public, documented API (check the host: a public developer API is
  often meant to be introspectable; report as Info at most).
- `null` data with an `errors` entry is a refusal, not access.

# STAY IN LANE
Read-only queries first. Do not send mutations unless the base request is a mutation and
the run is not in safe mode. No denial-of-service style deep nesting or huge alias counts
(10 aliases prove the point).
