using System.Threading;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Runtime;

namespace RecursiveAI.OneSsh.Tests;

/// <summary>Encrypted key files made by <c>ssh-keygen</c>, against its <c>sshd</c>.</summary>
public class ClientPassphraseTests
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(60);

    private const string Right = "a passphrase";

    private static async Task LogInAsync(SshdFixture sshd, SshPublicKeyCredential credential)
    {
        var settings = new SshClientSettings
        {
            Host = "127.0.0.1",
            Port = sshd.Port,
            UserName = Environment.UserName,
            Credentials = [credential],
            HostKeyVerifier = SshHostKeyVerifiers.KnownHosts(sshd.KnownHosts),
        };
        await using SshConnection connection = await SshConnection.ConnectAsync(settings).WaitAsync(Patience);
    }

    // Answers with the given passphrases in turn, then gives up.
    private static Func<CancellationToken, ValueTask<char[]?>> Typing(List<char[]?> handed, params string?[] answers) => _ =>
    {
        char[]? answer = handed.Count < answers.Length ? answers[handed.Count]?.ToCharArray() : null;
        handed.Add(answer);
        return ValueTask.FromResult(answer);
    };

    [Theory]
    [InlineData("ed25519")]
    [InlineData("ecdsa")]
    [InlineData("rsa")]
    public async Task ThePassphraseIsAskedOnlyForAnAcceptedKeyAndOnce(string type)
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        string path = Path.Combine(sshd.Directory, "protected");
        SshdFixture.KeyGen("-t", type, "-N", Right, "-C", "test key", "-f", path);
        var handed = new List<char[]?>();
        SshPublicKeyCredential credential = SshCredential.PrivateKey(await File.ReadAllBytesAsync(path), Typing(handed, "wrong", Right));
        using var key = credential.SigningKey;

        await Assert.ThrowsAsync<SshAuthenticationException>(() => LogInAsync(sshd, credential));
        Assert.Empty(handed);

        sshd.Authorize(path + ".pub");
        await LogInAsync(sshd, credential);
        await LogInAsync(sshd, credential);

        Assert.Equal(2, handed.Count);
        Assert.All(handed, typed => Assert.All(typed!, c => Assert.Equal('\0', c)));
    }

    // Which identity files are asked about, in order, as observed against OpenSSH 10.6 with the same answers.
    [Theory]
    [InlineData("c", "", "right", "", false)]
    [InlineData("p", "", "right", "", false)] // PEM, with its .pub file
    [InlineData("a", "", "wrong,right", "aa", true)]
    [InlineData("a b", "", "wrong,wrong,wrong,right", "aaab", true)]
    [InlineData("a b", "1", "wrong,right", "ab", true)]
    [InlineData("a", "5", "wrong,wrong,wrong,wrong,right", "aaaaa", true)]
    [InlineData("a", "0", "right", "", false)]
    [InlineData("a b", "", ",right", "ab", true)]
    public async Task TheOneLineCallsAskAsSshDoes(string identities, string prompts, string answers, string asked, bool accepted)
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Needs a shell script for SSH_ASKPASS.");
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        await using SshdFixture sshd = await SshdFixture.StartAsync();
        string At(string name) => Path.Combine(sshd.Directory, name);
        foreach (string name in new[] { "a", "b", "c" })
        {
            SshdFixture.KeyGen("-t", "ed25519", "-N", "right", "-C", "test key", "-f", At(name));
        }

        SshdFixture.KeyGen("-t", "ecdsa", "-m", "PEM", "-N", "right", "-C", "test key", "-f", At("p"));
        sshd.Authorize(At("a.pub"));
        sshd.Authorize(At("b.pub"));
        Directory.CreateDirectory(At("home/.ssh"));
        File.WriteAllText(At("home/.ssh/config"),
            $"Host box\n HostName 127.0.0.1\n Port {sshd.Port}\n IdentitiesOnly yes\n UserKnownHostsFile {sshd.KnownHosts}\n"
            + " PreferredAuthentications publickey\n"
            + (prompts.Length == 0 ? "" : $" NumberOfPasswordPrompts {prompts}\n")
            + string.Concat(identities.Split(' ').Select(name => $" IdentityFile {At(name)}\n")));
        File.SetUnixFileMode(At("home/.ssh/config"), UnixFileMode.UserRead | UnixFileMode.UserWrite);
        File.WriteAllLines(At("answers"), answers.Split(','));
        File.WriteAllText(At("asked"), "");
        File.WriteAllText(At("askpass"),
            $"#!/bin/sh\necho \"$1\" >> '{At("asked")}'\nsed -n \"$(wc -l < '{At("asked")}')p\" '{At("answers")}'\n");
        File.SetUnixFileMode(At("askpass"), UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        var variables = new Dictionary<string, string>
        {
            ["HOME"] = At("home"), ["USER"] = Environment.UserName, ["SSH_ASKPASS"] = At("askpass"), ["SSH_ASKPASS_REQUIRE"] = "force",
        };
        var environment = new SshEnvironment(name => variables.GetValueOrDefault(name), () => variables.Keys, At("etc"))
        {
            UsesAskPass = true,
        };

        Task<SshConnection> connecting = Ssh.ConnectAsync("box", environment, null, default).WaitAsync(Patience);
        if (accepted)
        {
            await (await connecting).DisposeAsync();
        }
        else
        {
            await Assert.ThrowsAsync<SshAuthenticationException>(() => connecting);
        }

        Assert.Equal(asked, string.Concat(File.ReadAllLines(At("asked")).Select(line => line.Split('\'')[1][^1..])));
    }

    [Theory]
    [InlineData(1, null)]
    [InlineData(3, "wrong")]
    public async Task GivingUpOrThreeWrongPassphrasesEndsTheKey(int asked, string? answer)
    {
        await using SshdFixture sshd = await SshdFixture.StartAsync();
        string path = Path.Combine(sshd.Directory, "protected");
        SshdFixture.KeyGen("-t", "ed25519", "-N", Right, "-C", "test key", "-f", path);
        sshd.Authorize(path + ".pub");
        var handed = new List<char[]?>();
        SshPublicKeyCredential credential = SshCredential.PrivateKey(
            await File.ReadAllBytesAsync(path), Typing(handed, answer, answer, answer, answer));

        await Assert.ThrowsAsync<SshAuthenticationException>(() => LogInAsync(sshd, credential));

        Assert.Equal(asked, handed.Count);
    }
}
