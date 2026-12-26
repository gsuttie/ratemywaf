# RateMyWaf.Mcp

Read-only [Model Context Protocol](https://modelcontextprotocol.io) server for RateMyWAF.

It discovers Azure Front Door and Application Gateway WAFs, grades each one A–F, lists findings, and analyses WAF logs using the same engine as the RateMyWAF Blazor app.

## Run

```bash
az login
dnx RateMyWaf.Mcp
```

Locally from a clone:

```bash
dotnet run --project src/RateMyWaf.Mcp
```

See [docs/mcp.md](https://github.com/gsuttie/ratemywaf/blob/main/docs/mcp.md) for client setup.
