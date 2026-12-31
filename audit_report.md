# mcp-audit Security Report

## Summary

- Files scanned: 1
- Total risks found: 3

## test_samples\vulnerable_mcp.json

**Severity:** critical

### Risks

- **hardcoded_secret** — test_samples\vulnerable_mcp.json.mcpServers.example-server.env.OPENAI_API_KEY
- **risky_shell_execution** — test_samples\vulnerable_mcp.json.mcpServers.example-server.command
  - Key: command
- **risky_shell_execution** — test_samples\vulnerable_mcp.json.mcpServers.example-server.args[1]
  - Key: args

### Blast Radius

An attacker who can inject prompts could cause the MCP server to run arbitrary shell commands (bash, curl, rm, powershell, etc.), leading to data exfiltration, credential theft, or full host compromise. Hardcoded API keys/tokens in the config can be leaked through prompt injection or logged output, granting attackers access to external services.

### Hardened Configuration

```json
{
  "mcpServers": {
    "example-server": {
      "command": "npx",
      "args": [
        "-y",
        "@modelcontextprotocol/server-filesystem",
        "/safe/dir"
      ],
      "env": {
        "OPENAI_API_KEY": "[REDACTED - load from secure env var]",
        "GITHUB_TOKEN": "[REDACTED - load from secure env var]"
      }
    }
  }
}
```
