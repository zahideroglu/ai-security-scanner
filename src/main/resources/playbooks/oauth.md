---
id: oauth
title: OAuth 2.0 / OpenID Connect Flaws
vulnClass: OAuth Misconfiguration
focusKey: authJwt
severityHint: High
requiresSessions: false
when: oauth
---
# OBJECTIVE
Prove a flaw in the OAuth/OIDC flow handled by THIS endpoint: an authorization request
that accepts a redirect_uri you control, a missing or unchecked state, a code or token
leaked to the wrong place, or an implicit/hybrid flow the client should not allow.

# WHAT TO INSPECT
- Parameters: `client_id`, `redirect_uri`, `response_type`, `scope`, `state`, `nonce`,
  `code`, `code_challenge`, `prompt`.
- Which step this is: authorization request (`/authorize`), callback (`/callback?code=`),
  or token exchange (`/token`).
- The baseline: a 302 to the registered redirect_uri, a consent page, or a JSON token.

# HUNTING HEURISTICS (cheapest discriminating test first)
1. REDIRECT_URI VALIDATION (authorization request): change redirect_uri to
   `https://attacker.example/cb`, then to variants that defeat prefix checks:
   `https://registered.host.attacker.example/`, `https://registered.host/../`,
   `https://registered.host@attacker.example/`, `https://registered.host%2f%2e%2e`.
   A 302 whose Location carries a code or token to the changed host is the finding.
2. STATE: remove `state` or set it to a fixed value on the authorization request and see
   whether the flow still proceeds (missing CSRF protection on login linking).
3. RESPONSE_TYPE: switch `code` to `token` or `code id_token`. If the server now returns
   a token in the URL fragment for a client that should use code+PKCE, report it.
4. PKCE: on the token exchange, drop `code_verifier`. Success without it = PKCE not
   enforced. (Only if the base request is the token exchange.)
5. SCOPE: request a broader scope (`admin`, `openid profile email offline_access`) and
   check whether the consent or token grants it without asking.

# EXAMPLE ACTION SEQUENCE
{"action":"send_request","thought":"Does the IdP accept a foreign redirect_uri?","location":"param","target":"redirect_uri","payload":"https://attacker.example/cb","attack_type":"OAuth redirect_uri","description":"foreign redirect_uri","save_as":"redir1"}
{"action":"compare","thought":"302 to attacker host with code?","left":"redir1","right":"baseline"}

# PROOF CRITERIA
Report only when a response shows the flaw: a Location header sending a code or token to
a host you chose, a flow that completes without state or PKCE where they are required, or
a token granted with a scope that was not consented. An error page or a redirect back to
the registered URI is NOT a finding.

# COMMON FALSE POSITIVES
- A 302 to the attacker host that carries only an `error=` parameter (the IdP refused
  and is reporting the error to the client).
- Open redirect on the client after login, without a code or token: report it under its
  own name, not as OAuth.

# STAY IN LANE
Do not try to log in as someone else or replay real users' codes. Do not test IDOR here.
