using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace RecursiveAI.OneSsh.Interop;

/// <summary>The test keys, certificates and files of one run, made in its work directory. Every key is a throwaway test key.</summary>
internal sealed class Lab
{
    public const string Password = "interop-test-password";

    private static readonly (string Type, string Bits)[] HostTypes =
        [("ed25519", "256"), ("rsa", "3072"), ("ecdsa256", "256"), ("ecdsa384", "384"), ("ecdsa521", "521")];

    private static readonly string[] Authorized = ["client_ed25519", "client_rsa", "client_ecdsa256"];
    private static readonly string[] Directories = ["/usr/bin", "/bin"];
    private readonly string _directory;

    public Lab(string directory, string primary)
    {
        // "host_ed25519", "client_ed25519" and "wrong" are the keys most rows use, whatever type the peer can take.
        _directory = Path.Combine(directory, primary == "ed25519" ? "keys" : "keys-" + primary);
        Directory.CreateDirectory(_directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        foreach ((string type, string bits) in HostTypes)
        {
            Generate("host_" + type, type == "ed25519" ? primary : type, type == "ed25519" && primary == "rsa" ? "3072" : bits);
        }

        foreach (string key in (string[])["client_ed25519", "client_rsa", "client_ecdsa256", "client_certified", "client_host", "wrong", "ca"])
        {
            string type = key[(key.IndexOf('_') + 1)..];
            if (key is "client_ed25519" or "wrong")
            {
                type = primary;
            }

            Generate(key, type is "rsa" or "ecdsa256" ? type : "ed25519", type == "rsa" ? "3072" : "256");
        }

        // client_certified is in no authorized_keys file: only its certificate lets it in. host_certified is a copy of the Ed25519
        // host key with a certificate beside it, so that the plain key's rows present no certificate.
        if (!File.Exists(KeyPath("host_certified") + "-cert.pub"))
        {
            File.Copy(KeyPath("host_ed25519"), KeyPath("host_certified"), overwrite: true);
            File.Copy(PublicPath("host_ed25519"), PublicPath("host_certified"), overwrite: true);
            Run(SshKeygen, "-q", "-s", KeyPath("ca"), "-I", "interop-user", "-n", User, "-V", "-5m:+52w", PublicPath("client_certified"));
            Run(SshKeygen, "-q", "-s", KeyPath("ca"), "-I", "interop-host", "-h", "-n", "127.0.0.1,[127.0.0.1]", "-V", "-5m:+52w", PublicPath("host_certified"));
        }

        AuthorizedKeys = Path.Combine(_directory, "authorized_keys");
        File.WriteAllLines(AuthorizedKeys, Authorized.Select(PublicLine));

        // Dropbear refuses a file its group may write, whatever the umask of this run; copies keep the mode.
        File.SetUnixFileMode(AuthorizedKeys, UnixFileMode.UserRead | UnixFileMode.UserWrite);

        AskPass = Path.Combine(_directory, "askpass");
        File.WriteAllText(AskPass, $"#!/bin/sh\necho {Password}\n");
        File.SetUnixFileMode(AskPass, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    }

    public string User { get; } = Environment.UserName;

    public string AuthorizedKeys { get; }

    public string AskPass { get; }

    public static string SshKeygen { get; set; } = "ssh-keygen";

    public string KeyPath(string name) => Path.Combine(_directory, name);

    public string PublicPath(string name) => KeyPath(name) + ".pub";

    /// <summary>The key type and base64 of a public key, without a comment.</summary>
    public string PublicLine(string name) => string.Join(' ', File.ReadAllText(PublicPath(name)).Split(' ')[..2]);

    public string Fingerprint(string name) =>
        "SHA256:" + Convert.ToBase64String(SHA256.HashData(Convert.FromBase64String(PublicLine(name).Split(' ')[1].Trim()))).TrimEnd('=');

    /// <summary>A copy a server may add to.</summary>
    public string CopyAuthorizedKeys(string work)
    {
        string path = Path.Combine(work, "authorized_keys");
        File.Copy(AuthorizedKeys, path, overwrite: true);
        return path;
    }

    /// <summary>The name a host-based login comes from. No lookup: the server takes it from the request.</summary>
    public const string ClientHost = "interop-client.test";

    /// <summary>
    /// The command in a mount namespace of its own (bubblewrap), where a directory holds only the files given. For OpenSSH's
    /// host-based login, which reads its trust, its switch and its host key from the installation's configuration directory.
    /// </summary>
    public static Command Overlay(Command command, string work, string directory, params (string Name, string Content)[] files)
    {
        directory = new DirectoryInfo(Path.GetDirectoryName(directory)!).ResolveLinkTarget(true) is { } real
            ? Path.Combine(real.FullName, Path.GetFileName(directory))
            : directory;
        var wrapped = new Command(Tool("bwrap"), "--die-with-parent", "--dev-bind", "/", "/", "--tmpfs", directory);
        foreach ((string name, string content) in files)
        {
            string path = Path.Combine(work, name);
            File.WriteAllText(path, content);
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            wrapped.Add("--ro-bind", path, Path.Combine(directory, name));
        }

        wrapped.Add([command.Program, .. command.Arguments]);
        foreach ((string name, string? value) in command.Environment)
        {
            wrapped.Environment[name] = value;
        }

        wrapped.Directory = command.Directory;
        return wrapped;
    }

    public static string Tool(string name) =>
        Directories.Select(d => Path.Combine(d, name)).FirstOrDefault(File.Exists) ?? name;

    public static string Run(string program, params string[] arguments)
    {
        var start = new ProcessStartInfo(program) { RedirectStandardOutput = true, RedirectStandardError = true, RedirectStandardInput = true };
        foreach (string argument in arguments)
        {
            start.ArgumentList.Add(argument);
        }

        using Process process = Process.Start(start)!;
        process.StandardInput.Close();
        string output = process.StandardOutput.ReadToEnd();
        string error = process.StandardError.ReadToEnd();
        process.WaitForExit();
        return process.ExitCode == 0 ? output : throw new InvalidOperationException($"{program} failed: {error}");
    }

    private void Generate(string name, string type, string bits)
    {
        if (!File.Exists(KeyPath(name)))
        {
            string algorithm = type.StartsWith("ecdsa", StringComparison.Ordinal) ? "ecdsa" : type;
            var arguments = new List<string> { "-q", "-t", algorithm, "-N", "", "-C", name + "-interop-test-key", "-f", KeyPath(name) };
            if (algorithm != "ed25519")
            {
                arguments.AddRange(["-b", bits]);
            }

            Run(SshKeygen, [.. arguments]);
        }
    }
}

/// <summary>
/// A SoftHSM2 token holding the lab's RSA client key (OpenSSH 7.4 reads no ECDSA key from a token). <c>ONESSH_SOFTHSM</c> names the installation (bin/softhsm2-util, the
/// module under lib/) and <c>SOFTHSM2_CONF</c>, set before the driver starts, its configuration.
/// </summary>
internal static class Token
{
    public const string Pin = "1234";

    private static readonly string? Root = Environment.GetEnvironmentVariable("ONESSH_SOFTHSM");

    public static bool Available => Root is not null && Environment.GetEnvironmentVariable("SOFTHSM2_CONF") is not null;

    public static string Module => Directory.GetFiles(Path.Combine(Root!, "lib"), "libsofthsm2.so", SearchOption.AllDirectories)[0];

    public static void Prepare(Lab lab, string work)
    {
        if (!Available)
        {
            return;
        }

        // Named for the key, so that a token left by an earlier run with other keys is not taken for this one.
        string label = "interop-" + lab.Fingerprint("client_rsa")[7..15].Replace('/', '_');
        string util = Path.Combine(Root!, "bin", "softhsm2-util");
        if (Lab.Run(util, "--module", Module, "--show-slots").Contains(label, StringComparison.Ordinal))
        {
            return;
        }

        string key = Path.Combine(work, "token.pem");
        File.Copy(lab.KeyPath("client_rsa"), key, overwrite: true);
        File.SetUnixFileMode(key, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        Lab.Run(Lab.SshKeygen, "-q", "-p", "-m", "PKCS8", "-P", "", "-N", "", "-f", key);
        Lab.Run(util, "--module", Module, "--init-token", "--free", "--label", label, "--so-pin", "13579135", "--pin", Pin);
        Lab.Run(util, "--module", Module, "--import", key, "--token", label, "--label", "client", "--id", "01", "--pin", Pin);
    }

    public static string AskPass(Lab lab, string work)
    {
        string path = Path.Combine(work, "askpin");
        File.WriteAllText(path, $"#!/bin/sh\necho {Pin}\n");
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        return path;
    }
}
