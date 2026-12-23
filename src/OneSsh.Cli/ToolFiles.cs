using System.Text;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneSsh.Cli;

/// <summary>Reading and writing the files of <c>onessh keygen</c>.</summary>
internal static class ToolFiles
{
    public const int MaxBytes = 32 * 1024 * 1024;

    public static byte[] Read(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        var content = new MemoryStream();
        byte[] buffer = new byte[64 * 1024];
        int read;
        while ((read = stream.Read(buffer)) > 0)
        {
            content.Write(buffer, 0, read);
            if (content.Length > MaxBytes)
            {
                throw new IOException($"{path} is over 32 MiB.");
            }
        }

        return content.ToArray();
    }

    /// <summary>The lines that say something, trimmed, with their numbers.</summary>
    public static IEnumerable<(int Number, string Text)> Lines(string path)
    {
        string[] lines = Encoding.UTF8.GetString(Read(path)).Split('\n');
        for (int i = 0; i < lines.Length; i++)
        {
            string text = lines[i].Trim();
            if (text.Length > 0 && text[0] != '#')
            {
                yield return (i + 1, text);
            }
        }
    }

    /// <summary>A public key or a certificate, from a line <c>type base64 [comment]</c>. Null for anything else, a line with
    /// options included. Nothing of the line is repeated to the user, since the file may be a private key named by mistake.</summary>
    public static (SshPublicKey Key, SshCertificate? Certificate, string Comment)? Parse(string line)
    {
        string[] fields = line.Split([' ', '\t'], 3, StringSplitOptions.RemoveEmptyEntries);
        if (fields.Length < 2)
        {
            return null;
        }

        string comment = fields.Length > 2 ? fields[2].Trim() : "";
        try
        {
            if (fields[0].Contains("-cert-", StringComparison.Ordinal))
            {
                var certificate = SshCertificate.Parse(Convert.FromBase64String(fields[1]));
                return certificate.TypeName == fields[0] ? (certificate.PublicKey, certificate, comment) : null;
            }

            var key = SshPublicKey.Parse(Convert.FromBase64String(fields[1]));
            return key.TypeName == fields[0] ? (key, null, comment) : null;
        }
        catch (FormatException)
        {
            // SshParseException is one too.
            return null;
        }
    }

    /// <summary>The one plain public key of a file.</summary>
    public static (SshPublicKey Key, string Comment) PublicKey(string path)
    {
        foreach ((_, string text) in Lines(path))
        {
            return Parse(text) is { Certificate: null } parsed
                ? (parsed.Key, parsed.Comment)
                : throw new FormatException($"{path} is not a public key file.");
        }

        throw new FormatException($"{path} holds no public key.");
    }

    /// <summary>Puts a file in place whole: written beside the target and renamed over it, so that a reader sees the old content or
    /// the new. A link is followed. A file that is there keeps its mode; a new one is readable by all (0644, less the umask), as
    /// nothing written here is secret.</summary>
    public static void Replace(string path, ReadOnlySpan<byte> content)
    {
        string target = new FileInfo(path) is { LinkTarget: not null } link
            ? link.ResolveLinkTarget(returnFinalTarget: true)!.FullName
            : Path.GetFullPath(path);
        string temporary = $"{target}.{Path.GetRandomFileName()}.tmp";
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead;
        }

        try
        {
            using (var stream = new FileStream(temporary, options))
            {
                stream.Write(content);
                if (!OperatingSystem.IsWindows() && File.Exists(target))
                {
                    File.SetUnixFileMode(stream.SafeFileHandle, File.GetUnixFileMode(target));
                }

                stream.Flush(flushToDisk: true);
            }

            File.Move(temporary, target, overwrite: true);
        }
        finally
        {
            File.Delete(temporary);
        }
    }
}
