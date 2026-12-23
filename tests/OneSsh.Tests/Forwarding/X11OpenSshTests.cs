using OneSsh.Tests.Server;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneSsh.Tests;

/// <summary>A real X client and server, through <c>ssh</c> to our server and through our client to <c>sshd</c>.</summary>
public class X11OpenSshTests
{
    // -X asks the display's SECURITY extension for a restricted cookie (ssh(1)); what reaches our server is the same.
    [Theory]
    [InlineData("-X")]
    [InlineData("-Y")]
    public async Task AnXClientReachesTheDisplayOfSsh(string option)
    {
        using var rig = new SshRig();
        using Xvfb display = await Xvfb.StartAsync(rig.Directory);
        rig.Variables["DISPLAY"] = display.Display;
        rig.Variables["XAUTHORITY"] = display.AuthorityFile;
        await using SshServerListener listener = await SshRig.ListenAsync(
            rig.Settings(new SshSessionPolicy { AllowExec = true, AllowX11Forwarding = true }).WithProcesses());

        SshRig.Ran ran = await rig.RunAsync(
            listener.LocalEndPoint.Port, [option, "-o", "XAuthLocation=/usr/bin/xauth", "-o", "ForwardX11Trusted=no"], Xvfb.Client);

        Assert.True(ran.Code == 0, ran.Error + ran.Log);
        Assert.Contains("name of display:    localhost:", ran.Output);
        Assert.Contains("number of screens:    1", ran.Output);
    }

    [Fact]
    public async Task AnXClientOnSshdReachesOurDisplay()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("Xvfb is used here.");
            return;
        }

        string directory = Directory.CreateTempSubdirectory("x11s-").FullName;
        try
        {
            using Xvfb display = await Xvfb.StartAsync(directory);

            // sshd runs xauth in the account's home; both it and the session are pointed at a file of the test's own.
            string authority = Path.Combine(directory, "remote-authority");
            string xauth = Path.Combine(directory, "xauth");
            File.WriteAllText(xauth, $"#!/bin/sh\nXAUTHORITY='{authority}' exec /usr/bin/xauth \"$@\"\n");
            File.SetUnixFileMode(xauth, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            await using SshdFixture sshd = await SshdFixture.StartAsync(
                $"X11Forwarding yes\nXAuthLocation {xauth}\nSetEnv XAUTHORITY={authority}\nPermitUserRC no\n");
            var forwarding = SshX11Forwarding.Trusted(display.Display, display.AuthorityFile);
            await using SshConnection connection = await sshd.ConnectAsync(change: s => s with { X11 = forwarding });

            SshResult result = await connection.RunAsync(Xvfb.Client);

            Assert.True(result.ExitStatus == 0, result.StandardError);
            Assert.Contains("name of display:    localhost:", result.StandardOutput);
            Assert.Contains("number of screens:    1", result.StandardOutput);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }
}
