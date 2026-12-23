using System.Globalization;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using BenchmarkDotNet.Reports;
using Renci.SshNet;
using RecursiveAI.OneSsh.Algorithms;

namespace RecursiveAI.OneSsh.Benchmarks;

/// <summary>What the numbers were taken with and on.</summary>
internal static class Machine
{
    public static void Describe(StringBuilder report)
    {
        report.Append("- OneSsh ").Append(Version(typeof(SshResult))).Append(", OneCrypto ").Append(Version(typeof(RecursiveAI.OneCrypto.Keys.ISigningKey)))
            .Append(", SSH.NET ").Append(Version(typeof(SshClient))).Append('\n');
        report.Append("- Server and information client: ").Append(Try(Path.Combine(TestServer.OpenSsh, "bin", "ssh"), "-V")).Append('\n');
        report.Append("- ").Append(RuntimeInformation.FrameworkDescription).Append(", SDK ").Append(Try("dotnet", "--version"))
            .Append(", ").Append(RuntimeInformation.OSDescription).Append(' ').Append(RuntimeInformation.OSArchitecture).Append('\n');
        report.Append("- Processor: ").Append(Processor()).Append(", ").Append(Environment.ProcessorCount).Append(" logical processors\n");
        AlgorithmsOnOneSide(report);
    }

    public static double Load()
    {
        string text = OperatingSystem.IsLinux() ? File.ReadAllText("/proc/loadavg") : Try("sysctl", "-n", "vm.loadavg").Trim('{', '}', ' ');
        return double.TryParse(text.Split(' ')[0], CultureInfo.InvariantCulture, out double load) ? load : double.NaN;
    }

    private static void AlgorithmsOnOneSide(StringBuilder report)
    {
        var info = new ConnectionInfo("localhost", "user", new NoneAuthenticationMethod("user"));
        SshAlgorithmPreferences[] sets = [SshAlgorithms.Default(SshRole.Client), SshAlgorithms.Legacy(SshRole.Client), SshAlgorithms.Fips(SshRole.Client)];
        foreach ((string kind, IEnumerable<string> theirs, Func<SshAlgorithmPreferences, IEnumerable<string>> ours) in new (string, IEnumerable<string>, Func<SshAlgorithmPreferences, IEnumerable<string>>)[]
        {
            ("Key exchange", info.KeyExchangeAlgorithms.Keys, set => set.KeyExchange),
            ("Host key", info.HostKeyAlgorithms.Keys, set => set.HostKey),
            ("Cipher", info.Encryptions.Keys, set => set.Ciphers),
            ("MAC", info.HmacAlgorithms.Keys, set => set.Macs),
        })
        {
            string[] mine = sets.SelectMany(ours).Where(SshAlgorithms.IsAvailable).Distinct(StringComparer.Ordinal).ToArray();
            report.Append("- ").Append(kind).Append(", only OneSsh: ").AppendJoin(' ', mine.Except(theirs))
                .Append("; only SSH.NET: ").AppendJoin(' ', theirs.Except(mine)).Append('\n');
        }
    }

    private static string Processor()
    {
        if (!OperatingSystem.IsLinux())
        {
            return Try("sysctl", "-n", "machdep.cpu.brand_string");
        }

        string[] lines = File.ReadAllLines("/proc/cpuinfo");
        string Value(string name) => lines.FirstOrDefault(line => line.StartsWith(name, StringComparison.Ordinal))?.Split(':', 2)[1].Trim() ?? "";
        string[] flags = (Value("flags") + " " + Value("Features")).Split(' ');
        string[] wanted = ["aes", "pclmulqdq", "avx2", "avx512f", "vaes", "vpclmulqdq", "sha_ni", "pmull", "sha2", "sha512"];
        return $"{Value("model name")} ({string.Join(' ', wanted.Where(flags.Contains))})";
    }

    private static string Version(Type type) =>
        type.Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0] ?? "unknown";

    private static string Try(string program, params string[] arguments)
    {
        try
        {
            return TestServer.Run(program, arguments).Trim();
        }
        catch (Exception exception) when (exception is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return "unknown";
        }
    }
}

/// <summary>The one-minute load average before, during and after a run.</summary>
internal sealed class LoadSampler : IDisposable
{
    private readonly List<double> _samples = [];
    private readonly double _before = Machine.Load();
    private readonly Timer _timer;

    public LoadSampler() => _timer = new Timer(_ =>
    {
        lock (_samples)
        {
            _samples.Add(Machine.Load());
        }
    }, null, TimeSpan.FromSeconds(10), TimeSpan.FromSeconds(10));

    public string Describe()
    {
        lock (_samples)
        {
            string during = _samples.Count == 0 ? "not sampled" : FormattableString.Invariant($"mean {_samples.Average():0.0}, highest {_samples.Max():0.0}");
            return FormattableString.Invariant($"- Load before {_before:0.0}; during {during}; after {Machine.Load():0.0}\n");
        }
    }

    public void Dispose() => _timer.Dispose();
}

/// <summary>One line per case and library, with the ratio to the comparator.</summary>
internal static class Table
{
    public static void Write(StringBuilder report, IEnumerable<Summary> summaries)
    {
        report.Append("| Row | Case | Library | Median | ± | Allocated | Median / comparator | Allocated / comparator |\n");
        report.Append("|---|---|---|---:|---:|---:|---:|---:|\n");
        var rows = summaries.SelectMany(summary => summary.Reports).Select(result => new
        {
            Report = result,
            Row = $"{result.BenchmarkCase.Descriptor.Type.Name.Replace("Benchmarks", "", StringComparison.Ordinal)} {result.BenchmarkCase.Descriptor.WorkloadMethod.Name}",
            Case = string.Join(' ', result.BenchmarkCase.Parameters.Items.Where(item => item.Name != "Library").Select(item => item.Value)),
            Library = (string)result.BenchmarkCase.Parameters["Library"],
        }).ToArray();
        foreach (var group in rows.GroupBy(row => (row.Row, row.Case)))
        {
            var comparator = group.FirstOrDefault(row => row.Library is Peer.SshNet or "sshd")?.Report;
            foreach (var row in group)
            {
                double? median = row.Report.ResultStatistics?.Median;
                long? allocated = row.Report.GcStats.GetBytesAllocatedPerOperation(row.Report.BenchmarkCase);
                bool ratio = row.Library is Peer.OneSsh or "OneSsh server";
                report.Append(CultureInfo.InvariantCulture, $"| {row.Row} | {row.Case.Replace('|', ' ')} | {row.Library} | ");
                if (median is null)
                {
                    report.Append("failed | | | | |\n");
                    continue;
                }

                report.Append(CultureInfo.InvariantCulture, $"{median / 1e6:0.000} ms | {row.Report.ResultStatistics!.StandardError * 1.96 / 1e6:0.000} | ")
                    .Append(CultureInfo.InvariantCulture, $"{allocated / 1024.0:0.#} KiB | ")
                    .Append(ratio && comparator?.ResultStatistics is { } other ? (median.Value / other.Median).ToString("0.00", CultureInfo.InvariantCulture) : "")
                    .Append(" | ")
                    .Append(ratio && comparator?.GcStats.GetBytesAllocatedPerOperation(comparator.BenchmarkCase) is long theirs and > 0 && allocated is long ours
                        ? ((double)ours / theirs).ToString("0.00", CultureInfo.InvariantCulture) : "")
                    .Append(" |\n");
            }
        }
    }
}
