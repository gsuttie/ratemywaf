using Azure.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using RateMyWaf.Mcp;
using RateMyWaf.Services;
using RateMyWaf.Services.Azure;

// stdout is reserved for MCP JSON-RPC. Every log line must go to stderr.
var builder = Host.CreateApplicationBuilder(args);

builder.Logging.ClearProviders();
builder.Logging.AddConsole(options =>
{
    options.LogToStandardErrorThreshold = LogLevel.Trace;
});
builder.Logging.SetMinimumLevel(LogLevel.Information);

var credentialMode = Environment.GetEnvironmentVariable("RATEMY_AZURE_CREDENTIAL");
var tenantId = Environment.GetEnvironmentVariable("RATEMY_AZURE_TENANT_ID");

builder.Services.AddHttpClient();
builder.Services.AddSingleton<TokenCredential>(_ => AzureCredentialFactory.Create(credentialMode, tenantId));
builder.Services.AddSingleton<IAzureApi, AzureApi>();
builder.Services.AddSingleton<IAzureSubscriptionCatalog, AzureSubscriptionService>();
builder.Services.AddSingleton<WafDiscoveryService>();
builder.Services.AddSingleton<WafLogAnalysisService>();
builder.Services.AddSingleton<WafAuditService>();

builder.Services
    .AddMcpServer()
    .WithStdioServerTransport()
    .WithTools<RateMyWafTools>();

await builder.Build().RunAsync();
