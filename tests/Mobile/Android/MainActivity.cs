using System.Threading.Tasks;
using Android.App;
using Android.OS;
using Android.Util;

namespace RecursiveAI.OneSsh.MobileSmoke;

/// <summary>Runs the smoke once, with the server's configuration from the intent, and writes each line to the log.</summary>
[Activity(Name = "org.recursiveai.onessh.smoke.MainActivity", MainLauncher = true, Exported = true)]
public sealed class MainActivity : Activity
{
    protected override void OnCreate(Bundle? savedInstanceState)
    {
        base.OnCreate(savedInstanceState);
        if (Intent?.GetStringExtra("config") is { } config)
        {
            string directory = FilesDir!.AbsolutePath;
            _ = Task.Run(() => global::MobileSmoke.RunAsync(config, directory, Write));
        }
    }

    // The log cuts long entries, so a long line goes out in pieces.
    private static void Write(string text)
    {
        foreach (string line in text.Split('\n'))
        {
            for (int at = 0; at < line.Length; at += 3000)
            {
                Log.Info("ONESSH", line.Substring(at, int.Min(3000, line.Length - at)));
            }
        }
    }
}
