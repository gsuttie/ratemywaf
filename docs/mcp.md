# RateMyWAF MCP server and Agent Skill

RateMyWAF ships a strictly read-only [Model Context Protocol](https://modelcontextprotocol.io) server (`RateMyWaf.Mcp`) and a bundled Agent Skill (`skills/ratemywaf-audit/SKILL.md`). Both reuse the same Azure discovery, A–F grading, findings, and log-analysis engine as the Blazor app.

The server talks MCP over **stdio**. Logs go to **stderr** so stdout stays JSON-RPC only.

## Prerequisites

- [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0)
- Azure CLI, signed in: `az login` (optionally `az login --tenant <tenant-id>`)
- **Reader** on the subscriptions you want to scan
- **Log Analytics Reader** on the workspace that receives WAF logs (needed for `ratemywaf_analyze_logs`)

No Azure access? Call `ratemywaf_scan` with `sampleData: true`. The built-in estate covers every grade band and does not call Azure.

### Authentication

The MCP server matches the Blazor app:

| Setting | Default | Meaning |
|---|---|---|
| `RATEMY_AZURE_CREDENTIAL` | Azure CLI | Set to `Default` to use `DefaultAzureCredential` with interactive browser sign-in disabled |
| `RATEMY_AZURE_TENANT_ID` | unset | Optional tenant ID passed to the credential |

The server never writes to Azure. v1 returns text fix guidance only; it does not generate PowerShell fix scripts.

## Run locally

From a clone of this repository:

```bash
az login
dotnet run --project src/RateMyWaf.Mcp
```

Once the NuGet tool is published:

```bash
dnx RateMyWaf.Mcp
```

`dnx` is the .NET 10 one-shot tool runner (`dotnet tool exec`). Until the package is on NuGet.org, use `dotnet run` from a clone.

## Client setup

Replace `/path/to/ratemywaf` with your clone path.

### Claude Code

Project file `.mcp.json`:

```json
{
  "mcpServers": {
    "ratemywaf": {
      "command": "dotnet",
      "args": ["run", "--project", "/path/to/ratemywaf/src/RateMyWaf.Mcp", "--no-launch-profile"]
    }
  }
}
```

Published tool:

```json
{
  "mcpServers": {
    "ratemywaf": {
      "command": "dnx",
      "args": ["RateMyWaf.Mcp"]
    }
  }
}
```

### Cursor

`.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "ratemywaf": {
      "command": "dotnet",
      "args": ["run", "--project", "/path/to/ratemywaf/src/RateMyWaf.Mcp", "--no-launch-profile"]
    }
  }
}
```

Published tool:

```json
{
  "mcpServers": {
    "ratemywaf": {
      "command": "dnx",
      "args": ["RateMyWaf.Mcp"]
    }
  }
}
```

### VS Code

`.vscode/mcp.json`:

```json
{
  "servers": {
    "ratemywaf": {
      "type": "stdio",
      "command": "dotnet",
      "args": ["run", "--project", "${workspaceFolder}/src/RateMyWaf.Mcp", "--no-launch-profile"]
    }
  }
}
```

Published tool:

```json
{
  "servers": {
    "ratemywaf": {
      "type": "stdio",
      "command": "dnx",
      "args": ["RateMyWaf.Mcp"]
    }
  }
}
```

## Agent Skill

Copy or point your client at `skills/ratemywaf-audit/SKILL.md`.

- **Claude Code:** copy the folder to `.claude/skills/ratemywaf-audit/` or `~/.claude/skills/ratemywaf-audit/`
- **Cursor:** copy the folder to `.cursor/skills/ratemywaf-audit/`
- **VS Code / Copilot:** copy the folder to `.github/skills/ratemywaf-audit/` or the skills location your agent uses

The skill teaches the audit order: list scope, scan, break hard caps first, then highest-point improvements, then log analysis before Prevention mode or exclusions.

## Tools

| Tool | Azure calls | Purpose |
|---|---|---|
| `ratemywaf_list_scope` | Yes | Tenants, subscriptions, Front Door / Application Gateway / WAF policy counts |
| `ratemywaf_scan` | Yes, unless `sampleData` | Grades, caps, improvements, findings, policy inventory |
| `ratemywaf_get_resource` | Yes, unless `sampleData` | One resource's rating, surfaces, linked policies, findings |
| `ratemywaf_analyze_logs` | Yes, unless `sampleData` | Totals, false-positive vs real-attack classification, period-over-period delta |
| `ratemywaf_scoring_model` | No | Categories, weights, A–F bands, hard caps, labels |

Every tool is annotated read-only, non-destructive, and idempotent. `ratemywaf_scoring_model` is closed-world; the others are open-world because they talk to Azure.

## Example prompts

- "Show the RateMyWAF scoring model."
- "Scan the sample estate with sampleData true and list every resource graded D or worse."
- "List my Azure subscriptions and scan Front Door WAFs in the production subscription."
- "Why is afd-contoso-marketing capped, and which change lifts the grade?"
- "Analyse the last 24 hours of WAF logs for agw-contoso-prod and tell me which rules look like false positives."
