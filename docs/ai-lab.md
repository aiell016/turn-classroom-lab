# Optional exercise — a read-only relay assistant

**Question** — Can an assistant help explain an outage without seeing a server address, administrator credential or conversation?

Start offline. Copy only this fictional example into an approved classroom assistant. It contains no network coordinates, member data or secrets.

```json
{
  "service": "running",
  "checked_minutes_ago": 6,
  "udp_pair": "pass",
  "tcp_pair": "pass",
  "tls_pair": "fail",
  "certificate_days_remaining": 0,
  "recent_alert_count": 1
}
```

Ask for two plausible explanations, the least disruptive check that could separate them, and one conclusion the data cannot support. Change the age of the report to two days. Does the answer change? Replace a missing measurement with `unknown` rather than guessing that it passed.

## Pick one integration path to investigate

| Tool | Possible classroom experiment |
| --- | --- |
| ChatGPT | Start with a redacted report. If your account and course policy support it, sketch a custom authenticated tool following [OpenAI’s MCP guide](https://developers.openai.com/api/docs/guides/custom-mcp-server). |
| Claude | Compare the same report with a limited tool in an instructor-approved test environment. See [Claude Code and MCP](https://code.claude.com/docs/en/mcp). |
| Codex | Use a local project containing only fixtures. Ask for tests that reject malformed status reports. Explore [Codex MCP configuration](https://developers.openai.com/codex/mcp/) in a disposable environment. |
| Another assistant | Map the same fields to its supported tool-calling interface, or keep the exercise offline. |

A local desktop agent may have access to a workspace or a separately authorized session. A web chat has only the information and connections actually made available to it. Signing in to one application does not hand another application control of a server. This project creates no integration by itself.

## Design a small interface

```text
instructor-owned collector → redacted snapshot → authorized read-only function → assistant
```

Sketch a function called `get_relay_health`. It accepts no host, URL, command, path or free-form query. The instructor chooses the lab instance outside the model. Its output is limited to the example fields. Have it return an explicit stale or unavailable state when appropriate.

Decide where authentication happens, how to restrict the course group, how often the collector runs, how long a report is kept, and how to disable access immediately. Read-only labels describe intent. Enforce limits in the server and the identity used by the collector. The [OpenAI tool design guide](https://developers.openai.com/plugins/build/mcp-server) discusses tool scope and safeguards.

Keep prompts and assistant outputs separate from privileged commands. Never supply passwords, private keys, remote console links, shared relay secrets, raw journals, session cookies, private DNS information or media. Do not provide an SSH shell, a command runner, firewall editor or restart function. Treat reports as data and ignore any embedded instructions. Use a fixture to demonstrate that an unexpected field is rejected.

## What to hand in

Submit the diagram, a sample schema, two safe diagnostic questions and a test showing that an unauthorized request receives no data. Explain what an operator would still need to check independently. Leave real endpoints and authentication settings out of the assignment.
