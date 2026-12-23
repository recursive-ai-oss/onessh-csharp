namespace RecursiveAI.OneSsh.Tests.Tool;

/// <summary>The tool's X11 flags against <c>sshd</c>, and the logins it takes from the environment.</summary>
public class ToolLoginTests
{
    [Theory]
    [InlineData("-Y", ":0", false, true, "")]
    [InlineData("-Y", null, false, false, "there is no display")]
    [InlineData("-X", ":0", true, false, "-Y lends it in full")]
    [InlineData("-x", ":0", true, false, "")]
    [InlineData("-Yx", ":0", false, false, "")]
    [InlineData("-xY", ":0", false, true, "")]
    [InlineData("-v", ":0", true, true, "")]
    public async Task X11FlagsWinOverTheConfiguration(string flag, string? display, bool configured, bool lent, string says)
    {
        Assert.SkipWhen(!File.Exists("/usr/bin/xauth"), "sshd needs xauth to forward X11.");
        string directory = Directory.CreateTempSubdirectory("onessh-x11-").FullName;
        try
        {
            // sshd's xauth writes to a file of the test's own, never to the account's.
            string authority = Path.Combine(directory, "authority");
            string xauth = Path.Combine(directory, "xauth");
            File.WriteAllText(xauth, $"#!/bin/sh\nXAUTHORITY='{authority}' exec /usr/bin/xauth \"$@\"\n");
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(xauth, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }

            await using SshdFixture sshd = await SshdFixture.StartAsync(
                $"X11Forwarding yes\nXAuthLocation {xauth}\nSetEnv XAUTHORITY={authority}\nPermitUserRC no\n");
            await using ToolRig rig = await ToolRig.StartAsync();
            rig.Secret("config", configured ? "ForwardX11 yes\nForwardX11Trusted yes\n" : "");
            if (display is not null)
            {
                rig.Variables["DISPLAY"] = display;
                rig.Variables["XAUTHORITY"] = "/dev/null";
            }

            var said = await rig.RunAsync(
                [flag, "-F", rig.PathOf("config"), "-i", sshd.UserKey, "-oUserKnownHostsFile=" + sshd.KnownHosts,
                    "-p", sshd.Port.ToString(System.Globalization.CultureInfo.InvariantCulture), Environment.UserName + "@127.0.0.1",
                    "echo \"display=$DISPLAY\""]);

            Assert.True(said.Status == 0, said.Error);
            Assert.Equal(lent, said.Output.Trim() != "display=");
            Assert.Contains(says, said.Error, StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public async Task SshAskPassOpensTheKeyAndAMissingProviderIsSaid()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "The askpass program here is a shell script.");
        await using ToolRig rig = await ToolRig.StartAsync();
        Directory.CreateDirectory(rig.PathOf(".ssh"));
        rig.AddKey("open sesame");
        string program = rig.PathOf("askpass");
        File.WriteAllText(program, "#!/bin/sh\ncase \"$1\" in *passphrase*) echo 'open sesame';; *) echo yes;; esac\n");
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(program, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }

        rig.Variables["SSH_ASKPASS"] = program;
        rig.Variables["SSH_ASKPASS_REQUIRE"] = "force";

        // The unknown host key is put to the program too, as ssh does, and recorded on its yes.
        var said = await rig.RunAsync(["-I", "/nowhere/token.so", .. rig.To("echo", "in")]);

        Assert.Equal((0, "in\n"), (said.Status, said.Output));
        Assert.Contains("/nowhere/token.so could not be loaded", said.Error, StringComparison.Ordinal);
        Assert.True(File.Exists(rig.KnownHosts));
    }
}
