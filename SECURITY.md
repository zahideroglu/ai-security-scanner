# Security Policy

AppSecHunter is a security-testing tool: it sends active requests to the systems you point it at. Use it only against systems you are authorized to test.

## Supported versions

Only the current `main` branch is maintained. There are no separately supported release lines.

## Reporting a vulnerability in AppSecHunter

If you find a security problem in the tool itself — for example a way for a target's response to make it send requests outside the intended host, leak credentials into an AI prompt or a report, or act without the consent dialogs — please report it privately:

- Open a private report through GitHub: **Security → Advisories → Report a vulnerability** on this repository.

Please include the commit you tested, what you did, what happened, and what you expected. A minimal reproduction (a request/response pair or a small test server) helps a lot.

This is a personal open-source project maintained on a best-effort basis; there is no guaranteed response time and no bug bounty.

## Handling of secrets

- API keys are read from environment variables or `~/.appsechunter/secrets.json`. They are not in the source tree.
- A `src/main/resources/secrets.json` is gitignored and is packaged into the jar only when the build is run with `-PbundleSecrets=true`. Do not publish a jar built that way.
- Keys and login profiles entered in the UI are stored by Burp in its extension settings, in plain text.

## What the tool does to a target

See "Status and limitations" in the [README](README.md#-status-and-limitations) for the consent model, which HTTP methods are sent in which mode, and what is not yet covered.
