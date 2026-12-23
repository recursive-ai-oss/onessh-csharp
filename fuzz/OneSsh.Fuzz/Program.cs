using OneSsh.Fuzz;
using OneSsh.Fuzz.Engine;
using SharpFuzz;

// One executable for the fuzz targets, chosen by ONESSH_FUZZ_TARGET because libFuzzer's .NET host passes no arguments.
//   replay <target> <file>...   runs saved inputs once each
//   seeds <target> <out dir>    writes starting inputs
(string Name, ReadOnlySpanAction Run, Action<string> WriteSeeds)[] targets =
[
    ("messages", CodecTarget.Run, CodecTarget.WriteSeeds),
    ("signatures", SignatureTarget.Run, SignatureTarget.WriteSeeds),
    ("transport", TransportTarget.Run, TransportTarget.WriteSeeds),
    ("known_hosts", KnownHostsTarget.Run, KnownHostsTarget.WriteSeeds),
    ("ssh_config", SshConfigTarget.Run, SshConfigTarget.WriteSeeds),
    ("authorized_keys", AuthorizedKeysTarget.Run, AuthorizedKeysTarget.WriteSeeds),
    ("socks", SocksTarget.Run, SocksTarget.WriteSeeds),
    ("scp", ScpTarget.Run, ScpTarget.WriteSeeds),
    ("x11", X11Target.Run, X11Target.WriteSeeds),
    ("engine-server", EngineServerTarget.Run, EngineServerTarget.WriteSeeds),
    ("engine-client", EngineClientTarget.Run, EngineClientTarget.WriteSeeds),
];

bool command = args.Length >= 1 && args[0] is "replay" or "seeds";
if (command && args.Length < 3)
{
    Console.Error.WriteLine("usage: replay <target> <file>... | seeds <target> <out dir>");
    return 2;
}

string name = command ? args[1] : Environment.GetEnvironmentVariable("ONESSH_FUZZ_TARGET") ?? targets[0].Name;
(string Name, ReadOnlySpanAction Run, Action<string> WriteSeeds) target = Array.Find(targets, t => t.Name == name);
if (target.Run is null)
{
    Console.Error.WriteLine($"unknown target; one of: {string.Join(", ", Array.ConvertAll(targets, t => t.Name))}");
    return 2;
}

if (!command)
{
    Fuzzer.LibFuzzer.Run(target.Run);
    return 0;
}

if (args[0] == "seeds")
{
    target.WriteSeeds(args[2]);
    return 0;
}

foreach (string file in args[2..])
{
    target.Run(File.ReadAllBytes(file));
    Console.WriteLine($"{file}: ok");
}

return 0;
