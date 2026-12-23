using System.Net;
using System.Net.Sockets;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Client.Configuration;
using RecursiveAI.OneSsh.Runtime;

namespace RecursiveAI.OneSsh.Tests;

// A host string is matched against settings and trust as what it connects to: an address in any spelling is that address.
public sealed class AddressAsNameTests
{
    private const string Name = "::1%.example.com";

    [Theory]
    [InlineData("127.1", "127.0.0.1")]
    [InlineData("0x7f.1", "127.0.0.1")]
    [InlineData("2130706433", "127.0.0.1")]
    [InlineData("127.0.0.1.", "127.0.0.1")]
    [InlineData("0:0:0:0:0:0:0:1", "::1")]
    [InlineData("::1%1", "::1")]
    [InlineData("FE80::1%eth9", "FE80::1%eth9")]
    [InlineData("FE80:0::1%eth9", "fe80::1%eth9")]
    [InlineData("fe80::1%eth0.100", "fe80::1%eth0.100")]
    [InlineData("Host.Example.", "Host.Example.")]
    [InlineData("a%b.example", "a%b.example")]
    public void AHostIsKeptAsWhatItConnectsTo(string written, string kept) =>
        Assert.Equal(kept, new SshClientSettings
        {
            Host = written,
            UserName = "user",
            HostKeyVerifier = SshHostKeyVerifiers.AcceptAnyInsecure(),
        }.Host);

    [Theory]
    [InlineData(Name)]
    [InlineData("::1%nowhere.example")]
    [InlineData("::1%eth9")]
    [InlineData("fe80::1%.example.com")]
    [InlineData("fe80::1%a.example")]
    [InlineData("fe80::1%a%b")]
    [InlineData("::1%")]
    [InlineData("[::1]:22")]
    public async Task WhatOnlyLooksLikeAnAddressOrANameIsRefused(string written)
    {
        Assert.Throws<ArgumentException>(() => HostAddress.Canonical(written));
        Assert.Throws<ArgumentException>(() => SshDestination.Parse("user@" + written));
        await Assert.ThrowsAnyAsync<Exception>(async () => await SshConfig.ResolveAsync(Request(written)));
    }

    [Fact]
    public async Task TheConfigurationNamesAnAddressAsItIsConnectedTo()
    {
        SshHostConfiguration typed = await SshConfig.ResolveAsync(Request("0x7f.1"));
        Assert.Equal(("127.0.0.1", "0x7f.1"), (typed.HostName.Value, typed.OriginalHost));
        SshHostConfiguration set = await SshConfig.ResolveAsync(Request("alias") with { Options = ["HostName=0:0:0:0:0:0:0:1"] });
        Assert.Equal("::1", set.HostName.Value);
        await Assert.ThrowsAsync<SshConfigurationException>(
            async () => await SshConfig.ResolveAsync(Request("alias") with { Options = ["HostName=" + Name] }));
    }

    private static SshConfigRequest Request(string host) => new()
    {
        Host = host,
        Files = [],
        LocalUserName = "user",
        HomeDirectory = Path.GetTempPath(),
        SystemConfigDirectory = Path.GetTempPath(),
    };

    [Fact]
    public async Task AnAddressWearingADomainNameIsNotConnectedTo()
    {
        ITestOutputHelper output = TestContext.Current.TestOutputHelper!;
        output.WriteLine($"IPAddress.TryParse={IPAddress.TryParse(Name, out IPAddress? parsed)} {parsed}");
        output.WriteLine($"known_hosts name matches *.example.com={KnownHostName.Glob("*.example.com", Name, ignoreCase: true)}");

        using var listener = new Socket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp);
        listener.Bind(new IPEndPoint(IPAddress.IPv6Loopback, 0));
        listener.Listen();
        int port = ((IPEndPoint)listener.LocalEndPoint!).Port;

        bool reached = false;
        try
        {
            SshDestination destination = SshDestination.Parse("user@" + Name);
            var settings = new SshClientSettings
            {
                Host = destination.Host,
                Port = port,
                UserName = "user",
                HostKeyVerifier = SshHostKeyVerifiers.AcceptAnyInsecure(),
            };
            await using Stream transport = await SshConnection.OpenTransportAsync(settings, default);
            reached = true;
        }
        catch (Exception ex) when (ex is ArgumentException or SocketException)
        {
            output.WriteLine($"refused: {ex.GetType().Name}: {ex.Message}");
        }

        Assert.False(reached, $"'{Name}' matches *.example.com and connected to [::1]");
    }

    [Fact]
    public async Task ADomainBlockOfTheConfigurationDoesNotReachAnAddress()
    {
        if (OperatingSystem.IsBrowser())
        {
            return;
        }

        using var listener = new Socket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp);
        listener.Bind(new IPEndPoint(IPAddress.IPv6Loopback, 0));
        listener.Listen();
        string file = Path.GetTempFileName();
        File.WriteAllText(file, $"Host *.example.com\n  ForwardAgent yes\n  Port {((IPEndPoint)listener.LocalEndPoint!).Port}\n");

        bool reached = false;
        try
        {
            SshHostConfiguration host = await SshConfig.ResolveAsync(new SshConfigRequest
            {
                Host = Name,
                Files = [new SshConfigFile(file)],
                LocalUserName = "user",
                HomeDirectory = Path.GetTempPath(),
                SystemConfigDirectory = Path.GetTempPath(),
            });
            Assert.Equal("yes", host.GetValue("forwardagent"));
            await using Stream transport = await ConfigConnection.Transport(host, TimeSpan.FromSeconds(5))(default);
            reached = true;
        }
        catch (Exception ex) when (ex is ArgumentException or SocketException)
        {
        }
        finally
        {
            File.Delete(file);
        }

        Assert.False(reached, "the block for *.example.com applied to a connection to [::1]");
    }
}
