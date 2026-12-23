using System;
using System.Threading.Tasks;
using Foundation;
using UIKit;

namespace RecursiveAI.OneSsh.MobileSmoke;

/// <summary>Runs the smoke once, with the server's configuration from the environment, prints each line and exits.</summary>
[Register("SmokeApp")]
public sealed class SmokeApp : UIApplicationDelegate
{
    public override bool FinishedLaunching(UIApplication application, NSDictionary? launchOptions)
    {
        if (Environment.GetEnvironmentVariable("SMOKE_CONFIG") is { } config)
        {
            string directory = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            System.IO.Directory.CreateDirectory(directory);
            _ = Task.Run(async () =>
            {
                bool passed = await global::MobileSmoke.RunAsync(config, directory, line => Console.WriteLine("ONESSH " + line));
                Environment.Exit(passed ? 0 : 1);
            });
        }

        return true;
    }

    public static void Main(string[] args) => UIApplication.Main(args, null, typeof(SmokeApp));
}

/// <summary>The one window, which the scene life cycle wants; Info.plist names this class.</summary>
[Register("SmokeScene")]
public sealed class SmokeScene : UIResponder, IUIWindowSceneDelegate
{
    [Export("window")]
    public UIWindow? Window { get; set; }

    [Export("scene:willConnectToSession:options:")]
    public void WillConnect(UIScene scene, UISceneSession session, UISceneConnectionOptions connectionOptions)
    {
        Window = new UIWindow((UIWindowScene)scene) { RootViewController = new UIViewController() };
        Window.MakeKeyAndVisible();
    }
}
