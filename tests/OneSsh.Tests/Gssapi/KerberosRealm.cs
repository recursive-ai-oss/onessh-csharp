using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;

namespace OneSsh.Tests;

/// <summary>An MIT Kerberos realm of the run's own: a KDC on a loopback port, and configuration, keytab and ticket cache in a
/// temporary directory. Tests using it are skipped unless <c>ONESSH_KERBEROS</c> names what <c>tools/peers/kerberos.sh</c>
/// prepared.</summary>
public sealed class KerberosRealm : IAsyncLifetime
{
    public const string Name = "ONESSH.TEST";

    private static readonly string? Prefix = System.Environment.GetEnvironmentVariable("ONESSH_KERBEROS");
    private readonly StringBuilder _log = new();
    private Process? _kdc;
    private string _directory = "";

    /// <summary>The variables that point a child process at this realm.</summary>
    public Dictionary<string, string> Variables { get; } = [];

    public static string User => System.Environment.UserName;

    public static string OpenSsh => Path.Combine(Prefix!, "openssh");

    /// <summary>What the KDC has logged.</summary>
    public string Log
    {
        get
        {
            lock (_log)
            {
                return _log.ToString();
            }
        }
    }

    public void SkipUnlessThere() =>
        Assert.SkipWhen(_kdc is null, "Set ONESSH_KERBEROS to what tools/peers/kerberos.sh prepared to run this (Linux).");

    public async ValueTask InitializeAsync()
    {
        if (Prefix is null || !OperatingSystem.IsLinux())
        {
            return;
        }

        _directory = Directory.CreateTempSubdirectory("onessh-krb5-").FullName;
        int port;
        using (var listener = new TcpListener(IPAddress.Loopback, 0))
        {
            listener.Start();
            port = ((IPEndPoint)listener.LocalEndpoint).Port;
        }

        string plugins = Directory.GetDirectories(Path.Combine(Prefix, "root", "usr", "lib"), "*-linux-*")
            .Select(d => Path.Combine(d, "krb5", "plugins", "kdb")).First(Directory.Exists);
        File.WriteAllText(PathOf("krb5.conf"),
            $"[libdefaults]\n default_realm = {Name}\n dns_lookup_kdc = false\n dns_lookup_realm = false\n"
            + " dns_canonicalize_hostname = false\n qualify_shortname = \"\"\n rdns = false\n forwardable = true\n"
            + $"[realms]\n {Name} = {{\n  kdc = 127.0.0.1:{port}\n }}\n[domain_realm]\n localhost = {Name}\n");
        File.WriteAllText(PathOf("kdc.conf"),
            $"[kdcdefaults]\n kdc_listen = 127.0.0.1:{port}\n kdc_tcp_listen = 127.0.0.1:{port}\n"
            + $"[realms]\n {Name} = {{\n  database_name = {PathOf("principal")}\n  key_stash_file = {PathOf("stash")}\n"
            + $"  acl_file = {PathOf("kadm5.acl")}\n  db_library = db2\n }}\n[dbmodules]\n db_module_dir = {plugins}\n"
            + "[logging]\n kdc = STDERR\n");
        Directory.CreateDirectory(PathOf("rcache"));
        Variables["KRB5_CONFIG"] = PathOf("krb5.conf");
        Variables["KRB5_KDC_PROFILE"] = PathOf("kdc.conf");
        Variables["KRB5CCNAME"] = "FILE:" + PathOf("ccache");
        Variables["KRB5_KTNAME"] = "FILE:" + PathOf("keytab");
        Variables["KRB5RCACHEDIR"] = PathOf("rcache");

        Run("sbin/kdb5_util", null, "create", "-s", "-P", "test master password", "-r", Name);
        Run("sbin/kadmin.local", null, "-q", $"addprinc -pw test-password {User}");
        Run("sbin/kadmin.local", null, "-q", "addprinc -randkey host/localhost");
        Run("sbin/kadmin.local", null, "-q", $"ktadd -k {PathOf("keytab")} host/localhost");

        _kdc = new Process { StartInfo = Command("sbin/krb5kdc", "-n", "-P", PathOf("kdc.pid")) };
        _kdc.OutputDataReceived += (_, e) => Append(e.Data);
        _kdc.ErrorDataReceived += (_, e) => Append(e.Data);
        _kdc.Start();
        _kdc.BeginOutputReadLine();
        _kdc.BeginErrorReadLine();

        // The library in this process reads the C environment, which Environment.SetEnvironmentVariable leaves alone.
        nint libc = NativeLibrary.Load("libc.so.6");
        var setenv = Marshal.GetDelegateForFunctionPointer<SetEnv>(NativeLibrary.GetExport(libc, "setenv"));
        foreach ((string name, string value) in Variables)
        {
            Assert.Equal(0, setenv(Encoding.UTF8.GetBytes(name + "\0"), Encoding.UTF8.GetBytes(value + "\0"), 1));
        }

        for (int attempt = 0; !Log.Contains("commencing operation", StringComparison.Ordinal); attempt++)
        {
            Assert.True(attempt < 200 && !_kdc.HasExited, "The KDC did not start: " + Log);
            await Task.Delay(50);
        }
    }

    /// <summary>A fresh ticket for <see cref="User"/>, good for <paramref name="lifetime"/>.</summary>
    public void Login(string lifetime = "1h") => Run("bin/kinit.mit", "test-password\n", "-l", lifetime, "-f", User);

    public void Logout() => File.Delete(PathOf("ccache"));

    public async ValueTask DisposeAsync()
    {
        if (_kdc is not null)
        {
            _kdc.Kill();
            await _kdc.WaitForExitAsync();
            _kdc.Dispose();
            Directory.Delete(_directory, recursive: true);
        }
    }

    private string PathOf(string name) => Path.Combine(_directory, name);

    private void Append(string? line)
    {
        lock (_log)
        {
            _log.AppendLine(line);
        }
    }

    private ProcessStartInfo Command(string program, params string[] arguments)
    {
        string root = Path.Combine(Prefix!, "root", "usr");
        var start = new ProcessStartInfo(Path.Combine(root, program), arguments)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        foreach ((string name, string value) in Variables)
        {
            start.Environment[name] = value;
        }

        start.Environment["LD_LIBRARY_PATH"] =
            string.Join(':', Directory.GetDirectories(Path.Combine(root, "lib"), "*-linux-*"));
        return start;
    }

    private void Run(string program, string? input, params string[] arguments)
    {
        using Process process = Process.Start(Command(program, arguments))!;
        process.StandardInput.Write(input);
        process.StandardInput.Close();
        Task<string> output = process.StandardOutput.ReadToEndAsync();
        string error = process.StandardError.ReadToEnd();
        Assert.True(process.WaitForExit(30_000), program + " hung");
        Assert.True(process.ExitCode == 0, $"{program}: {output.Result}{error}");
    }

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int SetEnv(byte[] name, byte[] value, int overwrite);
}
