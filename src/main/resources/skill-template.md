---
id: my-skill
title: My skill (rename me)
vulnClass: Business Logic
focusKey:
severityHint: Medium
requiresSessions: false
when: body, econ
---
# OBJECTIVE
One or two sentences: what this skill proves on the endpoint, in your own terms.
Example: "Prove that the discount endpoint accepts a coupon for a product it does not cover."

# WHEN IT RUNS
The `when:` line above decides which requests this skill is used on. Any of:
jwt, id, body, econ, write, url-param, graphql, multipart, oauth, auth, api, cache, or any.
The skill runs when the request shows at least one of them. Leave `when:` out and the
skill runs on every endpoint the agent tests.

# WHAT TO INSPECT
- Which parameters or headers matter, and what the baseline response tells you.

# HUNTING HEURISTICS (cheapest discriminating test first)
1. The first, cheapest test and what result would prove the flaw.
2. The next test if the first one is inconclusive.

# EXAMPLE ACTION SEQUENCE
{"action":"send_request","thought":"...","location":"param","target":"coupon","payload":"OTHER-PRODUCT-CODE","attack_type":"Coupon misuse","description":"foreign coupon","save_as":"c1"}
{"action":"compare","thought":"Applied?","left":"c1","right":"baseline"}

# PROOF CRITERIA
Exactly what an OBSERVATION must show before report_finding. Be strict: the agent
reports only what a response proves.

# COMMON FALSE POSITIVES
- Responses that look like success but are not.

# STAY IN LANE
What this skill must not do (other skills cover it), and any safety limits.
