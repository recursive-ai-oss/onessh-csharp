using System.Net;
using System.Text;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Runtime;
using RecursiveAI.OneSsh.X11;

namespace RecursiveAI.OneSsh.Tests;

/// <summary><c>DISPLAY</c>, the setup message, Xauthority and what <c>ssh_config</c> turns on.</summary>
public class X11FormatTests
{
    [Theory]
    [InlineData(":0", null, "/tmp/.X11-unix/X0", 0, 0)]
    [InlineData("unix:2.1", null, "/tmp/.X11-unix/X2", 2, 1)]
    [InlineData("myhost/unix:2", null, "/tmp/.X11-unix/X2", 2, 0)]
    [InlineData("localhost:10.0", "localhost", null, 10, 0)]
    [InlineData("tcp/example.test:1", "example.test", null, 1, 0)]
    [InlineData("[::1]:1", "::1", null, 1, 0)]
    [InlineData("::1:1", "::1", null, 1, 0)]
    [InlineData("/tmp/launch/org.xquartz:0", null, "/tmp/launch/org.xquartz", 0, 0)]
    public void DisplaysAreRead(string text, string? host, string? path, int number, int screen)
    {
        Assert.True(XDisplay.TryParse(text, unixSockets: true, _ => false, out XDisplay? display));
        Assert.Equal(new XDisplay(host, path, number, screen), display);
    }

    [Theory]
    [InlineData("")]
    [InlineData("host")]
    [InlineData(":")]
    [InlineData(":x")]
    [InlineData(":-1")]
    [InlineData(":59536")]
    [InlineData(":0.256")]
    [InlineData(":0.")]
    [InlineData("host::0")]
    [InlineData("a b:0")]
    public void WhatIsNotADisplayIsNot(string text)
    {
        Assert.False(XDisplay.TryParse(text, unixSockets: true, _ => false, out _));
        Assert.Throws<ArgumentException>(() => SshX11Forwarding.Trusted(text));
    }

    [Fact]
    public void ASetupIsReadFromAnyNumberOfBytesAndWrittenBack()
    {
        byte[] bytes = new XSetup((byte)'B', 11, 0, "MIT-MAGIC-COOKIE-1"u8.ToArray(), new byte[16]).Encode();
        Assert.Equal(12 + 20 + 16, bytes.Length);
        for (int i = 0; i < bytes.Length; i++)
        {
            Assert.Equal(0, XSetup.TryRead(bytes.AsSpan(0, i), out _));
        }

        Assert.Equal(bytes.Length, XSetup.TryRead(bytes, out XSetup? setup));
        Assert.Equal(bytes, setup!.Encode());
    }

    [Fact]
    public void TheCookieOfTheDisplayAskedForIsFound()
    {
        byte[] cookie = [1, 2, 3, 4];
        byte[] file = XAuthority.Create("here", 7, XAuthority.CookieProtocol, cookie);

        Assert.Equal(cookie, XAuthority.FindCookie(file, 7, "here"u8, local: true, []));
        Assert.Null(XAuthority.FindCookie(file, 8, "here"u8, local: true, []));
        Assert.Null(XAuthority.FindCookie(XAuthority.Create("here", 7, "XDM-AUTHORIZATION-1", cookie), 7, "here"u8, local: true, []));
        for (int i = 0; i < 20; i++)
        {
            Assert.Null(XAuthority.FindCookie(file.AsSpan(0, i), 7, "here"u8, local: true, []));
        }

        // An Internet entry: family 0, the address, "7", the name, the cookie.
        byte[] internet =
        [
            0, 0, 0, 4, 192, 0, 2, 1, 0, 1, (byte)'7', 0, 18, .. "MIT-MAGIC-COOKIE-1"u8, 0, 4, .. cookie,
        ];
        Assert.Equal(cookie, XAuthority.FindCookie(internet, 7, "here"u8, local: false, [IPAddress.Parse("192.0.2.1")]));
        Assert.Null(XAuthority.FindCookie(internet, 7, "here"u8, local: false, [IPAddress.Parse("192.0.2.2")]));
    }

    [Theory]
    [InlineData("ForwardX11 yes\n  ForwardX11Trusted yes", ":5", true)]
    [InlineData("ForwardX11 yes\n  ForwardX11Trusted yes\n  ForwardX11Timeout 1m", ":5", true)]
    [InlineData("ForwardX11 yes", ":5", false)]
    [InlineData("ForwardX11Trusted yes", ":5", false)]
    [InlineData("ForwardX11 yes\n  ForwardX11Trusted yes", null, false)]
    [InlineData("ForwardX11 yes\n  ForwardX11Trusted yes", "nonsense", false)]
    public async Task OnlyTrustedForwardingOfAKnownDisplayComesFromTheConfiguration(string lines, string? display, bool forwarded)
    {
        string home = Directory.CreateTempSubdirectory("x11c-").FullName;
        try
        {
            Directory.CreateDirectory(Path.Combine(home, ".ssh"));
            File.WriteAllText(Path.Combine(home, ".ssh", "config"), $"Host *\n  {lines}\n");
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(Path.Combine(home, ".ssh", "config"), UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }

            var environment = new SshEnvironment(
                name => name switch { "HOME" => home, "DISPLAY" => display, _ => null }, systemDirectory: home);
            var host = await environment.ResolveAsync(new SshDestination("u", "example.test", 22), null, default);
            Client.Configuration.ConfigConnection.Check(host, carriesOnly: false);

            SshClientSettings settings = environment.CreateSettings(host, [], SshHostKeyVerifiers.AcceptAnyInsecure());

            Assert.Equal(forwarded ? display : null, settings.X11?.Display);
            Assert.Equal(forwarded ? Path.Combine(home, ".Xauthority") : null, settings.X11?.AuthorityFile);
        }
        finally
        {
            Directory.Delete(home, recursive: true);
        }
    }
}
