using System.Globalization;
using System.Text;
using BenchmarkDotNet.Configs;
using BenchmarkDotNet.Diagnosers;
using BenchmarkDotNet.Engines;
using BenchmarkDotNet.Jobs;
using BenchmarkDotNet.Reports;
using BenchmarkDotNet.Running;
using BenchmarkDotNet.Toolchains.InProcess.Emit;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Benchmarks;

// Run with --filter, for example --filter '*ConnectBenchmarks*'. ONESSH_BENCH_QUICK=1 runs every case once, to see that it works;
// ONESSH_BENCH_ITERATIONS=N takes N timed iterations of one call each after two warm-up calls, for indicative numbers.
if (args.Length == 0)
{
    Console.Error.WriteLine("usage: --filter PATTERN... (BenchmarkDotNet arguments). See README.md.");
    return 2;
}

_ = TestServer.OpenSsh;
string output = Path.GetFullPath(Environment.GetEnvironmentVariable("ONESSH_BENCH_OUTPUT") ?? "bench-results");
bool quick = Environment.GetEnvironmentVariable("ONESSH_BENCH_QUICK") == "1";
int iterations = int.TryParse(Environment.GetEnvironmentVariable("ONESSH_BENCH_ITERATIONS"), out int wanted) ? wanted : 0;

// In process: the scratch servers and keys are shared by every case, and there is nothing to build again.
Job job = Job.Default.WithToolchain(InProcessEmitToolchain.Instance);
if (quick || iterations > 0)
{
    job = job.WithStrategy(RunStrategy.Monitoring).WithWarmupCount(quick ? 0 : 2).WithIterationCount(quick ? 1 : iterations)
        .WithInvocationCount(1).WithUnrollFactor(1);
}
else
{
    job = job.WithWarmupCount(3).WithIterationCount(10).WithIterationTime(Perfolizer.Horology.TimeInterval.FromMilliseconds(250));
}

ManualConfig config = ManualConfig.Create(DefaultConfig.Instance)
    .AddJob(job)
    .AddDiagnoser(MemoryDiagnoser.Default)
    .WithArtifactsPath(output);

var report = new StringBuilder();
Machine.Describe(report);
using var load = new LoadSampler();
try
{
    Summary[] summaries = BenchmarkSwitcher.FromAssembly(typeof(Cases).Assembly).Run(args, config).ToArray();
    report.Append(load.Describe()).Append('\n');
    Table.Write(report, summaries);
}
finally
{
    TestServer.Stop();
}

Directory.CreateDirectory(output);
string file = Path.Combine(output, $"table-{DateTime.UtcNow.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture)}.md");
File.WriteAllText(file, report.ToString());
Console.WriteLine(report);
Console.WriteLine(file);
return 0;
