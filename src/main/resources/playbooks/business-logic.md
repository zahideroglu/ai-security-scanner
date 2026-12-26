---
id: business-logic
title: Business Logic & Workflow Abuse
vulnClass: Business Logic
focusKey: businessLogic
severityHint: High
requiresSessions: false
---
# OBJECTIVE
Make the application do something economically or logically wrong by sending values
the UI would never allow: negative/zero price, huge or fractional quantity, tampered
totals/discounts, status/role fields the client should not set, or by skipping a
required workflow step. Scanners don't understand intent — you do.

# WHAT TO INSPECT
- Body/JSON fields with business meaning: `price, amount, qty, quantity, total, cost,
  discount, coupon, balance, status, role, currency, rate, fee`.
- Whether the server RECOMPUTES money/authority or TRUSTS the client value.
- Multi-step flows (cart -> checkout -> pay, initiate -> OTP -> confirm): can a step be
  skipped, reordered, or its committed values changed before the last step?

# HUNTING HEURISTICS (one tampered field per request)
1. Sign and range: `amount`/`price` -> 0, 0.01, -1; `quantity` -> -1, 0.5, beyond your limit.
2. Precision and rounding: 0.001, 0.005, 0.009 (does a sub-cent value round up, or make a
   percentage fee round to 0?), more decimals than the currency allows (100.999).
3. Numeric edge values, as JSON literal and as string: `NaN`, `Infinity`, `-0`, `1e308`,
   `9223372036854775807`, `9223372036854775808` (Int64 wrap), `1.5e2`, `"100"` vs `100`.
   A `NaN`/`Infinity`/negative result echoed in a total, or a stack trace, is the signal.
4. Locale: send `1.000` / `1.500,00` with `Accept-Language: tr-TR` and then `en-US`. The
   same string parsed to different amounts is a finding.
5. Authority fields: `status` -> "paid"/"approved", `role` -> "admin", self-approval.
6. Coupons and fees: reuse, stack two discounts, negative fee, discount above the total.
7. Workflow: call the post-OTP or post-payment step directly; change amount/recipient
   after the review step but before confirmation; replay a completed confirm step.
8. Lifecycle: refund/cancel a completed or already-refunded order, return what you did
   not buy (overlaps IDOR — note it).
9. Confirm IMPACT in the response (new total, accepted state) — not just a 200.

# EXAMPLE ACTION SEQUENCE
{"action":"note","thought":"POST /api/cart body has price:100, qty:1. Test if server trusts client price."}
{"action":"send_request","thought":"Set price to 0.01.","location":"body","target":"","payload":"{\"item\":\"x\",\"price\":0.01,\"qty\":1}","attack_type":"Price manipulation","description":"price->0.01","save_as":"r1"}
{"action":"compare","thought":"Did the server accept the tampered price?","left":"r1","right":"baseline"}
{"action":"send_request","thought":"Rejected. Try an Int64 overflow on qty.","location":"param","target":"qty","payload":"9223372036854775808","attack_type":"Numeric overflow","description":"qty Int64+1","save_as":"r2"}
{"action":"compare","thought":"Did the total wrap to a negative or odd value?","left":"r2","right":"baseline"}

# PROOF CRITERIA
Report ONLY when the OBSERVATION shows the server HONOURED the tampered value (total
reflects 0.01, status became 'paid', negative quantity credited balance, NaN/negative
total returned, two locales gave two amounts). A validation error (400/422) or an
unchanged authoritative total means the control held — not a finding. A stack trace on
an edge value is a separate, lower-severity error-handling finding.

# COMMON FALSE POSITIVES
- 400/422 rejecting the value = server-side validation works.
- Response echoes your input but the authoritative total is recomputed correctly.
- Client-side-only price shown that the backend ignores at charge time.

# STAY IN LANE
Do NOT fire SQLi/XSS — Burp covers those. Use the smallest values that prove the flaw
(0.01), never large or irreversible ones. Race conditions belong to the race-condition
agent. One tampered field per request so the OBSERVATION is unambiguous.
