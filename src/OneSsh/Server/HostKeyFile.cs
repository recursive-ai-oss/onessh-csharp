using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneSsh.Server;

/// <summary>Makes a server's host key file, which only its owner can read.</summary>
internal static class HostKeyFile
{
    private const UnixFileMode OwnerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite;

    // The mode given to CreateDirectory is for the last directory alone; those above it would follow the umask and might be
    // writable by the group, who could then put another key in this one's place.
    [UnsupportedOSPlatform("windows")]
    private static void CreatePrivate(string directory)
    {
        if (Directory.Exists(directory))
        {
            return;
        }

        if (Path.GetDirectoryName(directory) is { } parent)
        {
            CreatePrivate(parent);
        }

        Directory.CreateDirectory(directory, OwnerOnly | UnixFileMode.UserExecute);
    }

    // Written beside and moved into place, so that no one finds half a key and an existing one is never replaced.
    public static void Create(string path)
    {
        string directory = Path.GetDirectoryName(Path.GetFullPath(path))!;
        if (OperatingSystem.IsWindows() || OperatingSystem.IsBrowser())
        {
            Directory.CreateDirectory(directory);
        }
        else
        {
            CreatePrivate(directory);
        }

        using Ed25519PrivateKey key = Ed25519PrivateKey.Generate();
        using PrivateKeyInfo info = PrivateKeyInfo.FromEd25519(key);
        byte[] text = Encoding.ASCII.GetBytes(SshPrivateKey.Create(info, "onessh host key", default).ToPem());
        string temporary = Path.Combine(directory, "." + Path.GetRandomFileName());
        try
        {
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
            if (!OperatingSystem.IsWindows() && !OperatingSystem.IsBrowser())
            {
                options.UnixCreateMode = OwnerOnly;
            }

            using (var file = new FileStream(temporary, options))
            {
                file.Write(text);
                file.Flush(flushToDisk: true);
            }

            try
            {
                File.Move(temporary, path, overwrite: false);
            }
            catch (IOException) when (File.Exists(path))
            {
                // Another server made it first; that one is used.
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(text);
            File.Delete(temporary);
        }
    }
}
