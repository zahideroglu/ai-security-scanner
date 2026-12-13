# Writing agent skills

A skill (playbook) is a Markdown file that specializes the AI agent for one class of flaw. The agent reads
the whole file as its strategy for the endpoint it is testing, so write it the way you would brief a
colleague: what to look at, which test to try first, and what counts as proof.

## Where skills come from

1. **Bundled** skills ship inside the jar (`src/main/resources/playbooks/*.md`).
2. **Your own** skills: in **Settings → Agent skills**, tick **Load my own skills from a folder** and
   choose the folder. Every `*.md` file in it is loaded at the start of the next scan. A file whose `id`
   matches a bundled skill replaces it; any other `id` adds a new skill.

**Create an example skill** writes `my-skill.md` into that folder (it never overwrites an existing file).

## Front matter

```markdown
---
id: coupon-misuse
title: Coupon misuse
vulnClass: Business Logic
focusKey: businessLogic
severityHint: Medium
requiresSessions: false
when: body, econ
---
```

| Key | Meaning |
|---|---|
| `id` | Stable key. Defaults to the file name without `.md`. |
| `title` | Shown in progress lines and findings. |
| `vulnClass` | Finding type used for de-duplication and the report. |
| `focusKey` | `accessControl`, `businessLogic`, `authJwt`, `multiStep`, or blank. Ties the skill to the matching *Agent focus* toggle in Settings; blank means always eligible. |
| `severityHint` | The severity the agent should lean toward. |
| `requiresSessions` | `true` skips the skill unless at least one identity is saved in the Authorization Matrix. |
| `when` | Which requests the skill runs on (below). |

## `when:` signals

The router computes these signals for each request. A skill runs when the request shows **at least one**
of the signals its `when:` line names. Separate them with commas or spaces.

| Signal | Present when |
|---|---|
| `write` | The method is not GET, HEAD or OPTIONS. |
| `body` | A write request has body, JSON or XML parameters. |
| `id` | A numeric or UUID path segment, or a parameter that names an object or owner (`id`, `userId`, `orderId`…). |
| `econ` | A price, amount, quantity, discount or similar parameter. |
| `jwt` | A real JWT anywhere in the request. |
| `auth` | An Authorization, Cookie, X-Auth-Token or X-Api-Key header. |
| `url-param` | A non-cookie parameter whose value is a URL, or whose name is URL-like (`url`, `callback`, `redirect`, `avatar`…) and whose value looks like a host or path. |
| `graphql` | A path containing `graphql`, a JSON body with a GraphQL `query`, or a `query` parameter that is a GraphQL document. |
| `multipart` | `multipart/form-data` content or a file name part. |
| `oauth` | An `/oauth`, `/authorize`, `/openid`, `/connect` path, or an OAuth parameter (`redirect_uri`, `client_id`, `response_type`…). |
| `any` | Always. |

A skill **without** a `when:` line runs on every endpoint the agent tests (bundled skills without one keep
their built-in rules).

Skills whose `when:` names `write` or `multipart` are skipped in read-only runs, such as the background
hunter, because every state-changing request is refused there.

## Body

Free Markdown. The bundled skills use these sections, which work well:

- **OBJECTIVE**: what to prove on this endpoint.
- **WHAT TO INSPECT**: parameters, headers and baseline behaviour that matter.
- **HUNTING HEURISTICS**: the cheapest discriminating test first.
- **EXAMPLE ACTION SEQUENCE**: one JSON action per line, in the agent's action format.
- **PROOF CRITERIA**: what a response must show before `report_finding`.
- **COMMON FALSE POSITIVES** and **STAY IN LANE**.

## Agent actions a skill can use

| Action | Purpose |
|---|---|
| `send_request` | Send a modified copy of the base request (scope, guard and approval apply). |
| `replay_as_session` | Replay a saved request as another saved identity. |
| `compare` | Diff two saved responses. |
| `send_burst` | Send 2–10 copies together to test race conditions. Not available in read-only runs. |
| `oob_payload`, `oob_check` | Get a Burp Collaborator address and poll it for DNS/HTTP hits. Only when Burp's edition provides Collaborator. |
| `note`, `report_finding`, `finish` | Keep a note, report a proven issue, finish. |

Every request, including each burst, goes through the Burp scope check, the request guard and the approval
mode in **Settings → AI agent control**.
