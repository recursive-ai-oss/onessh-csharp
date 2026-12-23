namespace RecursiveAI.OneSsh;

/// <summary>The typed failure of what a browser lacks. A browser runtime has an in-memory file system and reaches no user files,
/// so the calls built on them say so instead of finding nothing.</summary>
internal static class BrowserGuard
{
    public static void ThrowIfBrowser(string message)
    {
        if (OperatingSystem.IsBrowser())
        {
            throw new PlatformNotSupportedException(message);
        }
    }
}
