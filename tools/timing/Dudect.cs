using System.Diagnostics;
using System.Security.Cryptography;

namespace RecursiveAI.OneSsh.Timing;

/// <summary>One operation whose time must not depend on which of two classes its input is in.</summary>
internal abstract class TimingTarget(string protection, string check)
{
    public string Protection { get; } = protection;

    public string Check { get; } = check;

    /// <summary>A difference is known and documented, or planted: the run is wrong if it does not show.</summary>
    public bool MustDiffer { get; init; }

    /// <summary>Untimed: builds the input of the next call for class 0 or 1.</summary>
    public abstract void Prepare(int inputClass);

    /// <summary>The timed call.</summary>
    public abstract void Run();
}

/// <summary>The dudect method (Reparaz, Balasch and Verbauwhede, "Dude, is my code constant time?", 2017): calls of two input
/// classes interleaved at random, then Welch's t-test on all times and on times cropped at a series of percentiles.</summary>
internal static class Dudect
{
    public const double Threshold = 4.5;
    private const int Crops = 100;

    /// <returns>The largest absolute t of all the crops and, signed as class 1 minus class 0, the t of the crop it was found
    /// at; the means and signed t of the uncropped times.</returns>
    public static (double MaxAbsT, double CropT, double T, double Mean0, double Mean1) Measure(TimingTarget target, int measurements)
    {
        var times = new long[measurements];
        byte[] classes = RandomNumberGenerator.GetBytes(measurements);
        for (int i = 0; i < measurements; i++)
        {
            classes[i] &= 1;
        }

        // Untimed calls until the runtime has compiled and warmed both paths.
        long start = Stopwatch.GetTimestamp();
        for (int i = 0; i < 2000 || Stopwatch.GetElapsedTime(start) < TimeSpan.FromMilliseconds(500); i++)
        {
            target.Prepare(i & 1);
            target.Run();
        }

        GC.Collect();
        for (int i = 0; i < measurements; i++)
        {
            target.Prepare(classes[i]);
            long before = Stopwatch.GetTimestamp();
            target.Run();
            times[i] = Stopwatch.GetTimestamp() - before;
        }

        var sorted = (long[])times.Clone();
        Array.Sort(sorted);
        double t = Welch(times, classes, long.MaxValue, out double mean0, out double mean1);
        double cropT = t;
        for (int k = 0; k < Crops; k++)
        {
            double quantile = 1.0 - Math.Pow(0.5, 10.0 * (k + 1) / Crops);
            long limit = sorted[Math.Min(sorted.Length - 1, (int)(quantile * sorted.Length))];
            double cropped = Welch(times, classes, limit, out _, out _);
            if (Math.Abs(cropped) > Math.Abs(cropT))
            {
                cropT = cropped;
            }
        }

        double nanoseconds = 1e9 / Stopwatch.Frequency;
        return (Math.Abs(cropT), cropT, t, mean0 * nanoseconds, mean1 * nanoseconds);
    }

    private static double Welch(long[] times, byte[] classes, long limit, out double mean0, out double mean1)
    {
        // Welford's running mean and variance, one accumulator per class.
        Span<double> count = stackalloc double[2]; // one per class
        Span<double> mean = stackalloc double[2]; // one per class
        Span<double> squares = stackalloc double[2]; // one per class
        for (int i = 0; i < times.Length; i++)
        {
            if (times[i] <= limit)
            {
                int c = classes[i];
                double delta = times[i] - mean[c];
                mean[c] += delta / ++count[c];
                squares[c] += delta * (times[i] - mean[c]);
            }
        }

        mean0 = mean[0];
        mean1 = mean[1];
        if (count[0] < 2 || count[1] < 2)
        {
            return 0;
        }

        double error = Math.Sqrt((squares[0] / (count[0] - 1) / count[0]) + (squares[1] / (count[1] - 1) / count[1]));
        return error == 0 ? 0 : (mean[1] - mean[0]) / error;
    }
}
