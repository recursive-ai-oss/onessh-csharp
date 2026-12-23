using System.Text;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Protocol.Authentication;
using RecursiveAI.OneSsh.Server;

namespace OneSsh.Tests;

/// <summary>Stands in for the engine: keeps what a layer sends and raises, and the clock is a field.</summary>
internal sealed class FakeHost(SshRole role) : ILayerHost
{
    public static readonly byte[] TestSessionId = [.. Enumerable.Range(1, 32).Select(i => (byte)i)];
    public static readonly byte[] TestHostKey = [9, 8, 7, 6];

    public Queue<byte[]> Sent { get; } = new();

    public List<byte[]> AllSent { get; } = [];

    public Queue<SshEvent> Events { get; } = new();

    public bool Paused { get; private set; }

    public SshException? Error { get; private set; }

    public SshDisconnectReason? Reason { get; private set; }

    public string? CompletedUser { get; private set; }

    public SshSessionPolicy? CompletedPolicy { get; private set; }

    public SshRole Role { get; } = role;

    public SshLimits Limits { get; set; } = SshLimits.Default;

    public TimeSpan Now { get; set; }

    public ReadOnlyMemory<byte> SessionId => TestSessionId;

    public ReadOnlyMemory<byte> ServerHostKey => TestHostKey;

    public string PeerIdentification => "SSH-2.0-Test";

    public IReadOnlyList<string> ServerSignatureAlgorithms { get; set; } = [];

    public bool ServerSupportsHostBoundAuthentication { get; set; }

    public void Send(ISshMessage message)
    {
        using var writer = new SshWriter();
        message.Write(writer);
        SendPayload(writer.Written);
    }

    public void SendPayload(ReadOnlySpan<byte> payload)
    {
        byte[] copy = payload.ToArray();
        Sent.Enqueue(copy);
        AllSent.Add(copy);
    }

    /// <summary>What the engine refused by itself: reports for logs, kept apart from the questions and results.</summary>
    public List<AuthenticationAttemptRefused> Refusals { get; } = [];

    public void Raise(SshEvent sshEvent)
    {
        if (sshEvent is AuthenticationAttemptRefused refused)
        {
            Refusals.Add(refused);
        }
        else
        {
            Events.Enqueue(sshEvent);
        }
    }

    public void PauseInput() => Paused = true;

    public void ResumeInput() => Paused = false;

    public void Close(SshException error, SshDisconnectReason reason, string description)
    {
        Error ??= error;
        Reason ??= reason;
    }

    public void PeerClosed(SshException error) => Error ??= error;

    public void CompleteAuthentication(string userName, SshSessionPolicy? policy)
    {
        Assert.Null(CompletedUser);
        CompletedUser = userName;
        CompletedPolicy = policy;
    }
}

/// <summary>A client or server authentication layer on a fake host.</summary>
internal sealed class Side
{
    private Side(FakeHost host, SshEngineOptions options)
    {
        Host = host;
        Layer = new AuthenticationLayer(host, options);
        Layer.Start();
    }

    public FakeHost Host { get; }

    public AuthenticationLayer Layer { get; }

    public static Side Client(SshAlgorithmPreferences? algorithms, params SshCredential[] credentials) => new(new FakeHost(SshRole.Client), new SshClientEngineOptions
    {
        UserName = "alice",
        Credentials = [.. credentials],
        Algorithms = algorithms ?? SshAlgorithms.Default(SshRole.Client),
    });

    public static Side Server(IEnumerable<string>? methods = null, string? banner = null, SshLimits? limits = null, SshAlgorithmPreferences? algorithms = null)
    {
        var host = new FakeHost(SshRole.Server) { Limits = limits ?? SshLimits.Default };
        return new(host, new SshServerEngineOptions
        {
            HostKeys = [],
            AuthenticationMethods = [.. methods ?? ["publickey", "password", "keyboard-interactive", "hostbased"]],
            Algorithms = algorithms ?? SshAlgorithms.Default(SshRole.Server),
            Banner = banner,
        });
    }

    /// <summary>A server that has accepted the service request and has nothing left to send.</summary>
    public static Side ReadyServer(IEnumerable<string>? methods = null, SshLimits? limits = null)
    {
        Side server = Server(methods, limits: limits);
        server.Receive(new ServiceRequestMessage("ssh-userauth"));
        server.Take();
        return server;
    }

    public void Receive(ISshMessage message) => Layer.Receive(Encode(message));

    public static byte[] Encode(ISshMessage message)
    {
        using var writer = new SshWriter();
        message.Write(writer);
        return writer.ToArray();
    }

    public void Request(AuthMethodData method, string user = "alice", string service = "ssh-connection") =>
        Receive(new UserAuthRequestMessage(user, service, method));

    public byte[] Take()
    {
        byte[] payload = Host.Sent.Dequeue();
        Assert.Empty(Host.Sent);
        return payload;
    }

    public UserAuthFailureMessage TakeFailure() => UserAuthFailureMessage.Read(Take());

    public T Event<T>()
        where T : SshEvent
    {
        T found = Assert.IsType<T>(Host.Events.Dequeue());
        Assert.Empty(Host.Events);
        return found;
    }

    public SshAuthenticationAttempt Attempt() => Event<AuthenticationRequested>().Attempt;

    public T Attempt<T>()
        where T : SshAuthenticationAttempt => Assert.IsType<T>(Attempt());
}

/// <summary>A client and a server layer wired together, with the test's answers standing for the application's.</summary>
internal sealed class Exchange(Side client, Side server)
{
    public Side Client { get; } = client;

    public Side Server { get; } = server;

    /// <summary>Server: how the application answers each attempt. The default refuses.</summary>
    public Action<AuthenticationLayer, SshAuthenticationAttempt> Decide { get; set; } = (layer, _) => layer.Reject();

    /// <summary>Client: how the application answers each question. The default signs and gives the password "secret".</summary>
    public Action<AuthenticationLayer, SshEvent>? Answer { get; set; }

    public List<string> ClientEvents { get; } = [];

    public void Run()
    {
        for (int step = 0; step < 2000; step++)
        {
            if (Server.Host.Events.TryDequeue(out SshEvent? question))
            {
                Decide(Server.Layer, ((AuthenticationRequested)question).Attempt);
            }
            else if (Client.Host.Events.TryDequeue(out SshEvent? ask))
            {
                ClientEvents.Add(ask.GetType().Name);
                (Answer ?? Default)(Client.Layer, ask);
            }
            else if (Client.Host.Error is null && Server.Host.Error is null && Client.Host.Sent.TryDequeue(out byte[]? toServer))
            {
                Server.Layer.Receive(toServer);
            }
            else if (Client.Host.Error is null && Server.Host.Error is null && Server.Host.Sent.TryDequeue(out byte[]? toClient))
            {
                Client.Layer.Receive(toClient);
            }
            else
            {
                return;
            }
        }

        Assert.Fail("The exchange did not end.");
    }

    public static void Default(AuthenticationLayer layer, SshEvent question)
    {
        switch (question)
        {
            case SignatureRequired signature:
                var credential = signature.Credential as SshPublicKeyCredential ?? ((SshHostBasedCredential)signature.Credential!).HostKey;
                layer.ProvideSignature(credential.SignAsync(signature.Algorithm, signature.Data).AsTask().GetAwaiter().GetResult());
                break;
            case PasswordRequired:
                layer.ProvidePassword("secret"u8);
                break;
            case BannerReceived:
                break;
            default:
                Assert.Fail($"Unexpected {question.GetType().Name}");
                break;
        }
    }
}

/// <summary>Keys and policy shared by the authentication tests.</summary>
internal static class TestKeys
{
    public static readonly SshSessionPolicy Policy = SshSessionPolicy.None;

    public static ISigningKey Ed25519() => PrivateKey.FromEd25519(Ed25519PrivateKey.Generate(), ownsKey: true);

    public static string Fixture(string name)
    {
        for (var directory = new DirectoryInfo(AppContext.BaseDirectory); directory is not null; directory = directory.Parent)
        {
            string path = Path.Combine(directory.FullName, "testdata", "auth", name);
            if (File.Exists(path))
            {
                return path;
            }
        }

        // The build output can be outside the repository.
        return Path.Combine(Path.GetDirectoryName(SourceFile())!, "..", "..", "..", "testdata", "auth", name);
    }

    public static ISigningKey Read(string name, string passphrase = "") => SshKeyFile.Read(File.ReadAllBytes(Fixture(name)), passphrase);

    public static byte[] Utf8(string text) => Encoding.UTF8.GetBytes(text);

    private static string SourceFile([System.Runtime.CompilerServices.CallerFilePath] string path = "") => path;
}
