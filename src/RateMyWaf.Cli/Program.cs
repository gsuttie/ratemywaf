using System.Reflection;
using Azure.Core;
using Azure.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using RateMyWaf.Cli;
using RateMyWaf.Cli.Estate;
using RateMyWaf.Cli.Gate;
using RateMyWaf.Cli.Reporting;
using RateMyWaf.Cli.Scanning;
using RateMyWaf.Cli.WhatIf;
using RateMyWaf.Models;
using RateMyWaf.Services;
using RateMyWaf.Services.Azure;

return await CliProgram.RunAsync(args);

namespace RateMyWaf.Cli
{
    internal static class ExitCodes
    {
        public const int Passed = 0;
        public const int Failed = 1;
        public const int Usage = 2;
        public const int CannotEvaluate = 3;
    }

    internal static class CliProgram
    {
        private static readonly HashSet<string> Flags = new(StringComparer.OrdinalIgnoreCase)
        {
            "no-live", "allow-grade-drop", "allow-warnings", "verbose", "help",
        };

        public static async Task<int> RunAsync(string[] args, TextWriter? stdout = null, TextWriter? stderr = null)
        {
            var output = stdout ?? Console.Out;
            var errors = stderr ?? Console.Error;
            CliArgs cli;
            try
            {
                cli = CliArgs.Parse(args, Flags);
            }
            catch (ArgumentException ex)
            {
                errors.WriteLine($"error: {ex.Message}");
                errors.WriteLine("Run 'ratemywaf help' for usage.");
                return ExitCodes.Usage;
            }

            using var cts = new CancellationTokenSource();
            ConsoleCancelEventHandler onCancel = (_, e) => { e.Cancel = true; cts.Cancel(); };
            Console.CancelKeyPress += onCancel;
            try
            {
                if (cli.Flag("help") && cli.Command != "help") { output.Write(Usage); return ExitCodes.Passed; }
                return cli.Command switch
                {
                    "scan" => await ScanAsync(cli, output, errors, cts.Token),
                    "gate" => await GateAsync(cli, output, errors, cts.Token),
                    "demo" => Demo(cli, output),
                    "rules" => Rules(cli, output),
                    "version" or "--version" => Version(output),
                    "help" or "--help" or "-h" => Help(output),
                    _ => throw new ArgumentException($"Unknown command '{cli.Command}'."),
                };
            }
            catch (ArgumentException ex)
            {
                errors.WriteLine($"error: {ex.Message}");
                errors.WriteLine("Run 'ratemywaf help' for usage.");
                return ExitCodes.Usage;
            }
            catch (Exception ex) when (ex is InvalidDataException or FileNotFoundException or DirectoryNotFoundException)
            {
                errors.WriteLine($"error: {ex.Message}");
                return ExitCodes.CannotEvaluate;
            }
            catch (Exception ex) when (ex is AuthenticationFailedException or CredentialUnavailableException or InvalidOperationException or HttpRequestException)
            {
                errors.WriteLine($"error: could not read the estate from Azure: {ex.Message}");
                errors.WriteLine("The gate fails closed: no result is a failed result. Check the pipeline identity has Reader on the subscriptions in scope.");
                return ExitCodes.CannotEvaluate;
            }
            catch (OperationCanceledException)
            {
                errors.WriteLine("Cancelled.");
                return ExitCodes.CannotEvaluate;
            }
            finally
            {
                Console.CancelKeyPress -= onCancel;
            }
        }

        // ── scan ────────────────────────────────────────────────────────────

        private static async Task<int> ScanAsync(CliArgs cli, TextWriter output, TextWriter errors, CancellationToken ct)
        {
            var snapshotPath = cli.Value("snapshot");
            var saveSnapshot = cli.Value("save-snapshot");
            var flows = EstateScanner.ParseFlow(cli.Value("flow"));
            var minGrade = ReadGrade(cli.Value("min-grade"));
            var allowWarnings = cli.Flag("allow-warnings");
            var jsonPath = cli.Value("json");
            var markdownPath = cli.Value("markdown");
            var tenant = cli.Value("tenant");
            var subscriptions = cli.Values("subscription");
            var credentialName = cli.Value("credential");
            using var loggers = CreateLoggers(cli.Flag("verbose"));
            cli.RejectUnknown();

            EstateStore store;
            string source;
            if (snapshotPath is not null)
            {
                if (saveSnapshot is not null) throw new ArgumentException("--save-snapshot needs a live scan; it cannot be combined with --snapshot.");
                store = EstateStore.Load(snapshotPath);
                if (subscriptions.Count == 0) subscriptions = store.SubscriptionIds.ToList();
                source = $"snapshot {Path.GetFileName(snapshotPath)} (captured {store.CapturedAt:yyyy-MM-dd HH:mm} UTC)";
            }
            else
            {
                if (subscriptions.Count == 0) throw new ArgumentException("scan needs --subscription (one or more), or --snapshot.");
                store = await RecordLiveAsync(subscriptions, tenant, flows, credentialName, loggers.Factory, ct);
                source = $"a live scan of {subscriptions.Count} subscription(s)";
                if (saveSnapshot is not null)
                {
                    store.Save(saveSnapshot);
                    errors.WriteLine($"Saved estate snapshot to {saveSnapshot} ({store.ResourceCount} resources).");
                }
            }

            var scan = await EstateScanner.ScanAsync(new StoreAzureApi(store), subscriptions, tenant ?? store.TenantId, flows, loggers.Factory, ct);
            output.Write(Reports.ScanConsole(scan, source));
            if (jsonPath is not null) File.WriteAllText(jsonPath, Reports.ScanJson(scan, source));
            if (markdownPath is not null) File.AppendAllText(markdownPath, Reports.ScanMarkdown(scan, source, minGrade) + Environment.NewLine);

            if (minGrade is null) return ExitCodes.Passed;
            var below = scan.Ratings.Where(r => GateEvaluator.Rank(r.Grade) > GateEvaluator.Rank(minGrade)).ToList();
            foreach (var r in below) errors.WriteLine($"{r.TargetName} is graded {r.Grade} ({r.Score}), below the minimum {minGrade}.");
            if (scan.Warnings.Count > 0 && !allowWarnings)
            {
                errors.WriteLine($"{scan.Warnings.Count} scan warning(s): the grades may be incomplete. Pass --allow-warnings to accept them.");
                return ExitCodes.Failed;
            }
            return below.Count == 0 ? ExitCodes.Passed : ExitCodes.Failed;
        }

        // ── gate ────────────────────────────────────────────────────────────

        private static async Task<int> GateAsync(CliArgs cli, TextWriter output, TextWriter errors, CancellationToken ct)
        {
            var whatIfPaths = cli.Values("whatif");
            var snapshotPath = cli.Value("snapshot");
            var noLive = cli.Flag("no-live");
            var saveSnapshot = cli.Value("save-snapshot");
            var flows = EstateScanner.ParseFlow(cli.Value("flow"));
            var tenant = cli.Value("tenant");
            var subscriptions = cli.Values("subscription");
            var credentialName = cli.Value("credential");
            var waiverPath = cli.Value("waivers");
            var jsonPath = cli.Value("json");
            var markdownPath = cli.Value("markdown");
            var options = new GateOptions
            {
                MinGrade = ReadGrade(cli.Value("min-grade")),
                MinGradeAllTargets = (cli.Value("min-grade-scope") ?? "affected").ToLowerInvariant() switch
                {
                    "affected" => false,
                    "all" => true,
                    var other => throw new ArgumentException($"Unknown --min-grade-scope '{other}'. Use affected or all."),
                },
                AllowGradeDrop = cli.Flag("allow-grade-drop"),
                AllowWarnings = cli.Flag("allow-warnings"),
                BlockOn = Enum.TryParse<RiskSeverity>(cli.Value("block-on") ?? "High", ignoreCase: true, out var level)
                    ? level
                    : throw new ArgumentException("--block-on must be High, Medium or Info."),
                MaxWaiverDays = int.TryParse(cli.Value("max-waiver-days") ?? "90", out var days) && days > 0
                    ? days
                    : throw new ArgumentException("--max-waiver-days must be a positive whole number."),
            };
            using var loggers = CreateLoggers(cli.Flag("verbose"));
            cli.RejectUnknown();

            if (whatIfPaths.Count == 0) throw new ArgumentException("gate needs at least one --whatif file.");
            if (snapshotPath is not null && noLive) throw new ArgumentException("Use --snapshot or --no-live, not both.");
            if (saveSnapshot is not null && (snapshotPath is not null || noLive)) throw new ArgumentException("--save-snapshot needs a live scan.");

            // 1. The proposed changes.
            var whatIfs = whatIfPaths.Select(WhatIfResult.Load).ToList();
            foreach (var (w, path) in whatIfs.Zip(whatIfPaths))
                if (w.Status.Equals("Failed", StringComparison.OrdinalIgnoreCase) || w.Error is not null)
                {
                    errors.WriteLine($"error: what-if in {path} did not succeed ({w.Status}): {w.Error}");
                    return ExitCodes.CannotEvaluate;
                }
            var changes = whatIfs.SelectMany(w => w.All).ToList();
            var diagnostics = whatIfs.SelectMany(w => w.Diagnostics).ToList();

            // 2. The estate as it is now.
            EstateStore current;
            string source;
            if (subscriptions.Count == 0)
                subscriptions = changes.Select(c => ResourceIds.SubscriptionOf(c.ResourceId))
                    .OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToList();

            if (snapshotPath is not null)
            {
                current = EstateStore.Load(snapshotPath);
                subscriptions = subscriptions.Concat(current.SubscriptionIds).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                source = $"snapshot {Path.GetFileName(snapshotPath)} (captured {current.CapturedAt:yyyy-MM-dd HH:mm} UTC)";
            }
            else if (noLive)
            {
                current = new EstateStore();
                source = "an empty estate (--no-live: every resource in the what-if is treated as new, and rule set currency is not checked)";
            }
            else
            {
                if (subscriptions.Count == 0)
                    throw new ArgumentException("No subscription in the what-if resource IDs; pass --subscription.");
                current = await RecordLiveAsync(subscriptions, tenant, flows, credentialName, loggers.Factory, ct);
                source = $"a live scan of {subscriptions.Count} subscription(s)";
                if (saveSnapshot is not null) current.Save(saveSnapshot);
            }
            if (subscriptions.Count == 0)
                throw new ArgumentException("No subscription in the what-if resource IDs; pass --subscription.");
            current.SubscriptionIds.Clear();
            current.SubscriptionIds.AddRange(subscriptions);

            // 3. The estate as it would be: the same store with the predicted changes applied.
            var proposed = current.Clone();
            foreach (var change in changes) proposed.Apply(change);

            // 4. Grade both with the unchanged RateMyWAF engine, then decide.
            tenant ??= current.TenantId;
            var before = await EstateScanner.ScanAsync(new StoreAzureApi(current), subscriptions, tenant, flows, loggers.Factory, ct);
            var after = await EstateScanner.ScanAsync(new StoreAzureApi(proposed), subscriptions, tenant, flows, loggers.Factory, ct);
            var waivers = waiverPath is null ? new List<Waiver>() : Waivers.Load(waiverPath);

            var result = GateEvaluator.Evaluate(before, after, changes, diagnostics, waivers, options, source);
            result.WhatIfFiles.AddRange(whatIfPaths.Select(Path.GetFileName).OfType<string>());

            output.Write(Reports.GateConsole(result));
            foreach (var line in Reports.Annotations(result)) output.WriteLine(line);
            if (jsonPath is not null) File.WriteAllText(jsonPath, Reports.GateJson(result));
            if (markdownPath is not null) File.AppendAllText(markdownPath, Reports.GateMarkdown(result) + Environment.NewLine);
            return result.Passed ? ExitCodes.Passed : ExitCodes.Failed;
        }

        // ── demo, rules, help ───────────────────────────────────────────────

        private static int Demo(CliArgs cli, TextWriter output)
        {
            var flows = EstateScanner.ParseFlow(cli.Value("flow"));
            var minGrade = ReadGrade(cli.Value("min-grade"));
            var markdownPath = cli.Value("markdown");
            cli.RejectUnknown();

            var subs = DemoDataService.Subscriptions().Select(s => s.SubscriptionId).ToList();
            var combined = new WafScanResult { SubscriptionIds = subs };
            foreach (var flow in flows) combined.Merge(DemoDataService.Scan(flow, subs));
            combined.SubscriptionIds = subs;

            output.Write(Reports.ScanConsole(combined, "the built-in Contoso demo estate"));
            if (markdownPath is not null) File.AppendAllText(markdownPath, Reports.ScanMarkdown(combined, "the built-in Contoso demo estate", minGrade) + Environment.NewLine);
            if (minGrade is null) return ExitCodes.Passed;
            return combined.Ratings.Any(r => GateEvaluator.Rank(r.Grade) > GateEvaluator.Rank(minGrade)) ? ExitCodes.Failed : ExitCodes.Passed;
        }

        private static int Rules(CliArgs cli, TextWriter output)
        {
            cli.RejectUnknown();
            output.WriteLine("Change risks the gate reports (blocks at --block-on, default High):");
            foreach (var id in RiskCatalog.Ids)
            {
                output.WriteLine($"  {id}  {RiskCatalog.Title(id)}");
                output.WriteLine($"         Fix: {RiskCatalog.Fix(id)}");
            }
            return ExitCodes.Passed;
        }

        private static int Version(TextWriter output)
        {
            var version = typeof(CliProgram).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "unknown";
            output.WriteLine($"ratemywaf {version}");
            return ExitCodes.Passed;
        }

        private static int Help(TextWriter output)
        {
            output.Write(Usage);
            return ExitCodes.Passed;
        }

        private const string Usage = """
            RateMyWAF command line: grades Azure Front Door and Application Gateway WAFs A to F,
            and gates infrastructure-as-code changes before they deploy.

            ratemywaf scan  --subscription <id> [--subscription <id> ...]
                            [--tenant <id>] [--flow all|frontdoor|appgateway]
                            [--min-grade <A-F>] [--allow-warnings]
                            [--save-snapshot <file>] [--snapshot <file>]
                            [--json <file>] [--markdown <file>]
                            [--credential cli|default] [--verbose]
              Grades the estate as it is. --snapshot grades a saved snapshot with no Azure access.

            ratemywaf gate  --whatif <file> [--whatif <file> ...]
                            [--snapshot <file> | --no-live] [--subscription <id> ...]
                            [--min-grade <A-F>] [--min-grade-scope affected|all]
                            [--allow-grade-drop] [--block-on High|Medium|Info]
                            [--waivers <file>] [--max-waiver-days <n>] [--allow-warnings]
                            [--json <file>] [--markdown <file>] [--save-snapshot <file>]
                            [--tenant <id>] [--flow ...] [--credential cli|default] [--verbose]
              Grades the estate before and after the changes in one or more what-if files
              (az deployment ... what-if --result-format FullResourcePayloads --no-pretty-print -o json)
              and fails when a grade drops, a changed resource is below --min-grade, a change risk
              at or above --block-on is not waived, or the estate could not be read in full.

            ratemywaf demo  [--flow ...] [--min-grade <A-F>] [--markdown <file>]
              Grades the built-in Contoso demo estate (no Azure access).

            ratemywaf rules
              Lists the change risks (RMW001 to RMW015) and how to fix each.

            Exit codes: 0 passed, 1 gate failed, 2 usage error, 3 could not evaluate (fails closed).
            --markdown appends, so it can point at $GITHUB_STEP_SUMMARY.

            """;

        // ── Plumbing ────────────────────────────────────────────────────────

        private static string? ReadGrade(string? value)
        {
            if (value is null) return null;
            if (!GateEvaluator.IsGrade(value)) throw new ArgumentException($"'{value}' is not a grade. Use A, B, C, D, E or F.");
            return value.ToUpperInvariant();
        }

        private static async Task<EstateStore> RecordLiveAsync(
            IReadOnlyCollection<string> subscriptions, string? tenant, IReadOnlyCollection<WafFlowKind> flows,
            string? credentialName, ILoggerFactory loggerFactory, CancellationToken ct)
        {
            var credential = CreateCredential(credentialName);
            using var services = new ServiceCollection().AddHttpClient().BuildServiceProvider();
            var live = new AzureApi(credential, services.GetRequiredService<IHttpClientFactory>(), loggerFactory.CreateLogger<AzureApi>());

            var store = new EstateStore { TenantId = tenant, CapturedAt = DateTimeOffset.UtcNow };
            store.SubscriptionIds.AddRange(subscriptions);
            var recorder = new RecordingAzureApi(live, store);

            // The first Resource Graph call proves access; a failure here throws and the gate fails closed.
            await EstateScanner.ScanAsync(recorder, subscriptions, tenant, flows, loggerFactory, ct);
            await EstateScanner.PrefetchCataloguesAsync(recorder, subscriptions, tenant, ct);
            return store;
        }

        private static TokenCredential CreateCredential(string? name) => (name ?? "cli").ToLowerInvariant() switch
        {
            // Azure CLI by default: in a pipeline that is the identity azure/login or AzureCLI@2 signed in.
            "cli" => new AzureCliCredential(),
            "default" => new DefaultAzureCredential(new DefaultAzureCredentialOptions { ExcludeInteractiveBrowserCredential = true }),
            _ => throw new ArgumentException($"Unknown --credential '{name}'. Use cli or default."),
        };

        private sealed class Loggers(ILoggerFactory factory) : IDisposable
        {
            public ILoggerFactory Factory { get; } = factory;
            public void Dispose() => Factory.Dispose();
        }

        private static Loggers CreateLoggers(bool verbose) => verbose
            ? new Loggers(LoggerFactory.Create(b => b
                .SetMinimumLevel(LogLevel.Information)
                .AddConsole(o => o.LogToStandardErrorThreshold = LogLevel.Trace)
                .AddFilter("System.Net.Http", LogLevel.Warning)))
            : new Loggers(NullLoggerFactory.Instance);
    }
}
