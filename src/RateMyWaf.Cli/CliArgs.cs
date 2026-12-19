namespace RateMyWaf.Cli;

/// <summary>A small, dependency-free parser: a command, then --name value pairs and --flags.</summary>
internal sealed class CliArgs
{
    private readonly Dictionary<string, List<string>> _values = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _flags = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _read = new(StringComparer.OrdinalIgnoreCase);

    public string Command { get; private init; } = "help";

    public static CliArgs Parse(string[] args, IReadOnlySet<string> flagNames)
    {
        var parsed = new CliArgs { Command = args.Length == 0 ? "help" : args[0].ToLowerInvariant() };
        for (var i = 1; i < args.Length; i++)
        {
            var arg = args[i];
            if (!arg.StartsWith("--", StringComparison.Ordinal) || arg.Length == 2)
                throw new ArgumentException($"Unexpected argument '{arg}'. Options start with --.");

            var name = arg[2..];
            string? value = null;
            var eq = name.IndexOf('=');
            if (eq >= 0) { value = name[(eq + 1)..]; name = name[..eq]; }

            if (flagNames.Contains(name))
            {
                if (value is not null) throw new ArgumentException($"--{name} is a flag and takes no value.");
                parsed._flags.Add(name);
                continue;
            }

            if (value is null)
            {
                if (i + 1 >= args.Length || args[i + 1].StartsWith("--", StringComparison.Ordinal))
                    throw new ArgumentException($"--{name} needs a value.");
                value = args[++i];
            }
            if (!parsed._values.TryGetValue(name, out var list)) parsed._values[name] = list = new List<string>();
            list.Add(value);
        }
        return parsed;
    }

    public bool Flag(string name)
    {
        _read.Add(name);
        return _flags.Contains(name);
    }

    public string? Value(string name)
    {
        _read.Add(name);
        if (!_values.TryGetValue(name, out var list)) return null;
        if (list.Count > 1) throw new ArgumentException($"--{name} was given more than once.");
        return list[0];
    }

    /// <summary>All values of a repeatable option; comma-separated values are split.</summary>
    public List<string> Values(string name)
    {
        _read.Add(name);
        return _values.TryGetValue(name, out var list)
            ? list.SelectMany(v => v.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)).ToList()
            : new List<string>();
    }

    /// <summary>Throws for any option the command never asked about, so a typo is not silently ignored.</summary>
    public void RejectUnknown()
    {
        var unknown = _values.Keys.Concat(_flags).Where(k => !_read.Contains(k)).ToList();
        if (unknown.Count > 0)
            throw new ArgumentException($"Unknown option(s) for '{Command}': {string.Join(", ", unknown.Select(u => "--" + u))}.");
    }
}
