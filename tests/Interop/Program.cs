using System;
using System.Runtime.Versioning;
using RecursiveAI.OneSsh.Interop;

// Peers are run from Unix programs and sockets.
[assembly: SupportedOSPlatform("linux")]

// Drives other SSH implementations, as black boxes, against this library. See README.md in this folder.
switch (args)
{
    case ["matrix", .. var options]:
        return await Matrix.RunAsync(options).ConfigureAwait(false);
    case ["servers", "--key", var key, .. var destinations] when destinations.Length > 0:
        return await RealServers.RunAsync(key, destinations).ConfigureAwait(false);
    case ["sshnet", .. var driver]:
        return SshNetDriver.Run(driver);
    default:
        Console.Error.WriteLine("usage: matrix --peers DIR [...] | servers --key FILE [user@]host ... | sshnet ...");
        return 2;
}
