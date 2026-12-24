using System.Globalization;
using RecursiveAI.OneSsh.Timing;

// timing [--n MEASUREMENTS] [--only TEXT] [--padding-keys KEYS]
int measurements = 200_000;
string only = "";
int paddingKeys = 0;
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
    else if (args[i] == "--padding-keys")
    {
        paddingKeys = int.Parse(args[i + 1], CultureInfo.InvariantCulture);
    }
}

bool sound = true;
Console.WriteLine(FormattableString.Invariant($"measurements per target: {measurements}; threshold |t| {Dudect.Threshold}"));
Console.WriteLine("Differences and signed t are class 1 minus class 0; \"crop t\" is the signed t at the crop where max abs t was found.");
Console.WriteLine("| Protection | Check | max abs t | crop t | t, uncropped | difference ns | class 0 ns | class 1 ns | Result |");
Console.WriteLine("|---|---|---:|---:|---:|---:|---:|---:|---|");
foreach (TimingTarget target in paddingKeys > 0 ? Targets.Padding(paddingKeys) : Targets.All())
{
    // The control always runs: without it nothing else in the run means anything.
    if (target.Protection != "control" && !(target.Protection + " " + target.Check).Contains(only, StringComparison.OrdinalIgnoreCase))
    {
        continue;
    }

    (double t, double cropT, double uncropped, double mean0, double mean1) = Dudect.Measure(target, measurements);
    bool differs = !(t < Dudect.Threshold);
    sound &= differs == target.MustDiffer;
    string result = (differs, target.MustDiffer) switch
    {
        (false, false) => "pass",
        (true, false) => "LEAK",
        (true, true) => "differs, as it must",
        (false, true) => "MISSED a known difference",
    };
    Console.WriteLine(FormattableString.Invariant(
        $"| {target.Protection} | {target.Check} | {t:0.00} | {cropT:+0.00;-0.00} | {uncropped:+0.00;-0.00} | {mean1 - mean0:+0.00;-0.00} | {mean0:0.0} | {mean1:0.0} | {result} |"));
    (target as IDisposable)?.Dispose();
}

return sound ? 0 : 1;
