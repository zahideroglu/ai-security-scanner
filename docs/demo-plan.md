# Demo recording plan

A 60–90 second screen recording for the README and the launch posts. Record it against the local Juice Shop
from `benchmark/juice-shop/` so no real system appears. Use a test account; blur nothing because nothing
real is on screen.

## Setup

- Burp with only AppSec Hunter loaded, Juice Shop at `http://localhost:3000`, scope set to it.
- Provider: a local model (for example Ollama), so the recording shows "no API key, no credits".
- Settings → AI agent control: **Smart**, effort **Medium**, site-map logging on.
- Window 1600×900; Burp's font size up one step so text reads in a GIF.

## Shots

| # | Seconds | Shot | Caption |
|---|---|---|---|
| 1 | 0–8 | Settings: provider preset list, a local model selected, **Test** succeeds | Your model. Local or your own key. |
| 2 | 8–20 | Proxy history → right-click a `/rest/basket/2` request → **Explore this request (AI)**; the Copilot tab answers with a short plan | Explore any request, like Burp AT. |
| 3 | 20–40 | Run the agent on `/api/BasketItems`; the approval dialog shows a POST with the raw request; click **Send** | Smart mode asks before anything that changes state. |
| 4 | 40–55 | Site map: the agent's requests with the cyan highlight and the `AppSec Hunter agent:` comment; send one to Repeater | Every agent request is in Burp. |
| 5 | 55–70 | Findings tab: the basket IDOR finding with request/response evidence | Findings come with proof. |
| 6 | 70–85 | Settings → Agent skills: **Create an example skill**, the `my-skill.md` file opens | Teach it your own skills in Markdown. |

## Output

- `docs/demo.gif` (under 10 MB, 12–15 fps) for the README; an MP4 for LinkedIn.
- Add the GIF under the "A Burp AT style agent on your own model" heading in both READMEs.
