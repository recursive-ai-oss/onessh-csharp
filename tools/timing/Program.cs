using System.Globalization;
using RecursiveAI.OneSsh.Timing;

// timing [--n MEASUREMENTS] [--only TEXT]
int measurements = 200_000;
string only = "";
for (int i = 0; i + 1 < args.Length; i += 2)
{
    if (args[i] == "--n")
    {
        measurements = int.Parse(args[i + 1], CultureInfo.InvariantCulture);
    }
    else if (args[i] == "--only")
    {
        only = args[i + 1];
    }
}

bool sound = true;
Console.WriteLine(FormattableString.Invariant($"measurements per target: {measurements}; threshold |t| {Dudect.Threshold}"));
Console.WriteLine("| Protection | Check | max abs t | class 0 ns | class 1 ns | Result |");
Console.WriteLine("|---|---|---:|---:|---:|---|");
foreach (TimingTarget target in Targets.All())
{
    // The control always runs: without it nothing else in the run means anything.
    if (target.Protection != "control" && !(target.Protection + " " + target.Check).Contains(only, StringComparison.OrdinalIgnoreCase))
    {
        continue;
    }

    (double t, double mean0, double mean1) = Dudect.Measure(target, measurements);
    bool differs = !(t < Dudect.Threshold);
    sound &= differs == target.MustDiffer;
    string result = (differs, target.MustDiffer) switch
    {
        (false, false) => "pass",
        (true, false) => "LEAK",
        (true, true) => "differs, as it must",
        (false, true) => "MISSED a known difference",
    };
    Console.WriteLine(FormattableString.Invariant($"| {target.Protection} | {target.Check} | {t:0.00} | {mean0:0} | {mean1:0} | {result} |"));
    (target as IDisposable)?.Dispose();
}

return sound ? 0 : 1;
