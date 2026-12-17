---
id: race-condition
title: Race Condition / Limit Overrun
vulnClass: Race Condition
focusKey: businessLogic
severityHint: High
requiresSessions: false
when: write
---
# OBJECTIVE
Prove that THIS state-changing endpoint can be used more times than allowed when the
same request arrives at the same moment: a coupon or gift card redeemed twice, a balance
spent twice, a vote or like counted twice, a one-time token used twice, a rate limit
bypassed.

# WHAT TO INSPECT
- What the request consumes: a code, a balance, a quota, a one-time token, a stock count.
- What the baseline says after one use: "applied", new balance, remaining count.
- Whether a second, sequential identical request is refused (that refusal is your control).

# HUNTING HEURISTICS (cheapest discriminating test first)
1. CONTROL: resend the request once, normally. If the second sequential try is accepted
   too, there is no limit to race; stop and report business logic only if that itself
   is wrong.
2. BURST: if the sequential retry is refused, use send_burst with count 5-10 on the
   same request. More than one success (status, message or changed counter) in the
   burst = limit overrun.
3. VERIFY: read the resulting state with a read request (balance, order list, coupon
   status) and compare against baseline to show the double effect.

# EXAMPLE ACTION SEQUENCE
{"action":"send_request","thought":"Control: is a second sequential redeem refused?","location":"param","target":"code","payload":"<same code>","attack_type":"Race control","description":"sequential retry","save_as":"seq"}
{"action":"send_burst","thought":"Sequential retry refused. Fire 8 at once.","count":8,"description":"parallel redeem","save_as":"burst"}
{"action":"compare","thought":"How many succeeded?","left":"burst_0","right":"seq"}

# PROOF CRITERIA
Report only when the burst shows more successful uses than the control allows (two or
more success responses where the sequential retry was refused) or a read afterwards
shows the effect applied more than once. Different timings alone are not a finding.

# COMMON FALSE POSITIVES
- Every burst response is the same refusal: the server serializes correctly.
- Successes that are idempotent (the same item added once, shown several times).

# STAY IN LANE
Keep bursts small (at most 10) and only on the endpoint under test. This skill needs a
state-changing request, so it never runs in safe (read-only) mode, and each burst goes
through the same approval as any other state-changing request.
