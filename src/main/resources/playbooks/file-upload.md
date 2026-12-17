---
id: file-upload
title: Insecure File Upload
vulnClass: Unrestricted File Upload
focusKey: businessLogic
severityHint: High
requiresSessions: false
when: multipart
---
# OBJECTIVE
Prove that the upload handled by THIS endpoint accepts a file it should refuse, stores it
somewhere it can be fetched and interpreted, or trusts client-supplied metadata (name,
type, size, path).

# WHAT TO INSPECT
- The multipart part with `filename=`: original name, Content-Type, the field name.
- What the baseline response returns: a URL or id of the stored file, a preview, an error.
- Any server-side processing hint: image resize, PDF render, virus scan, CSV import.

# HUNTING HEURISTICS (cheapest discriminating test first)
1. EXTENSION CHECK: change only the filename to `test.html`, then `test.svg`,
   `test.php.jpg`, `test.jpg.php`, `test.pHp`, `test.php%00.jpg` (location=body, target
   is the original filename). Note which are accepted.
2. CONTENT-TYPE TRUST: keep a disallowed extension but send `Content-Type: image/png`
   for the part. Accepted = the server trusts the client's type.
3. HARMLESS ACTIVE CONTENT: for an accepted `.svg` or `.html`, upload
   `<svg xmlns="http://www.w3.org/2000/svg"><text>appsec-hunter-probe</text></svg>` and
   fetch the returned URL with send_request on the same host. Served inline with an
   active content type from the application's own origin = stored XSS risk.
4. PATH IN FILENAME: `../../probe.txt`, `..%2f..%2fprobe.txt`. A stored path outside the
   upload folder, shown in the response, is a finding.
5. SIZE / COUNT LIMITS only if the response states them and they are not enforced.

# EXAMPLE ACTION SEQUENCE
{"action":"send_request","thought":"Does the filter check the extension?","location":"body","target":"filename=\"avatar.png\"","payload":"filename=\"probe.svg\"","attack_type":"File upload","description":"svg extension","save_as":"up1"}
{"action":"compare","thought":"Accepted? Look for the stored URL.","left":"up1","right":"baseline"}

# PROOF CRITERIA
Report only with evidence from responses: a disallowed type accepted AND retrievable from
the application origin with an active content type, a filename path traversal reflected
in the stored location, or a server that executes or renders the uploaded content. An
upload that is accepted but stored as an attachment download (Content-Disposition:
attachment) or on a separate sandbox domain is Low at most.

# COMMON FALSE POSITIVES
- The upload is accepted but renamed to a random name with a safe extension.
- Files are served from a separate, cookieless domain.

# STAY IN LANE
Never upload executable server code (no web shells), malware test files or anything
large. The harmless SVG/text probe above is the only active content. Every upload
changes state, so this skill does not run in safe (read-only) mode.
