---
id: ssrf
title: Server-Side Request Forgery (SSRF)
vulnClass: Server-Side Request Forgery
focusKey:
severityHint: High
requiresSessions: false
when: url-param
---
# OBJECTIVE
Prove that the server fetches a URL you control from a parameter of THIS endpoint: a
webhook, image/avatar URL, import/feed URL, PDF/preview generator, redirect target or
callback. Burp's scanner finds some blind cases with Collaborator; you find the ones
that need reading the response or chaining.

# WHAT TO INSPECT
- Parameters whose name or value looks like a URL, host or path: url, uri, link, src,
  href, image, avatar, feed, webhook, callback, redirect, next, dest, target, host,
  domain, file, path, template, proxy.
- The baseline response for that parameter: does it echo fetched content, a title, a
  size, an error message, or only "ok"? That decides whether the test is visible or blind.

# HUNTING HEURISTICS (cheapest discriminating test first)
1. OUT-OF-BAND (if the oob_payload action is offered): get a payload, put
   `http://<payload>/` in the URL parameter, send, then oob_check. A DNS or HTTP
   interaction from the target proves the server made the request.
2. LOOPBACK: replace the value with `http://127.0.0.1/`, `http://localhost/`,
   `http://[::1]/`. Compare status, length and error text against an external
   unreachable host such as `http://203.0.113.1/` (TEST-NET, never answers).
   Different behaviour for loopback than for the dead host = the server is fetching.
3. CLOUD METADATA (only as proof, read-only): `http://169.254.169.254/latest/meta-data/`
   (AWS), `http://metadata.google.internal/computeMetadata/v1/` (GCP, needs a header,
   so usually only an error difference), `http://169.254.169.254/metadata/instance`
   (Azure). Report as soon as the response shows metadata keys; do not read credentials.
4. FILTER BYPASS (only when 2 shows a filter): decimal or hex IP (`http://2130706433/`,
   `http://0x7f000001/`), a redirect through a URL you already proved is fetched,
   `http://127.0.0.1.nip.io/`, alternate schemes `file:///etc/hostname`.

# EXAMPLE ACTION SEQUENCE
{"action":"oob_payload","thought":"avatar_url is fetched server-side? Get a Collaborator host first."}
{"action":"send_request","thought":"Point avatar_url at the OOB host.","location":"param","target":"avatar_url","payload":"http://abc123.oastify.com/x.png","attack_type":"SSRF","description":"avatar_url to OOB host","save_as":"oob1"}
{"action":"oob_check","thought":"Did the server call the OOB host?"}
{"action":"compare","thought":"Record the response difference too.","left":"oob1","right":"baseline"}

# PROOF CRITERIA
Report ONLY with one of: an out-of-band interaction from the target after your request;
content in the response that can only come from an internal address (metadata keys,
an internal service banner, a local file's content); or a clear, repeatable behaviour
difference between loopback/internal and an unreachable external address, shown by
compare on saved handles. Severity High when internal content is returned, Medium for
blind or behaviour-only proof.

# COMMON FALSE POSITIVES
- The URL is only stored and shown back to the browser (client-side fetch, not SSRF).
- An interaction that comes from your own browser or a link-preview bot, not the target:
  check the client IP and timing in oob_check.
- A validation error that is the same for every URL.

# STAY IN LANE
Do not scan internal ports in bulk or try to read cloud credentials. One loopback and
one metadata request are enough to prove the flaw. Do not test IDOR or JWT here.
