using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Messages;

namespace RecursiveAI.OneSsh.Tests;

// Text a server chose reaches a person without the characters that move, hide or reorder what is shown.
public sealed class ServerTextTests
{
    [Fact]
    public async Task AskPassQuestionsCarryNoFormatCharacters()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string directory = Directory.CreateTempSubdirectory("askpass-").FullName;
        string program = Path.Combine(directory, "askpass"), asked = Path.Combine(directory, "asked");
        File.WriteAllText(program, $"#!/bin/sh\nprintf %s \"$1\" > '{asked}'\necho x\n");
        File.SetUnixFileMode(program, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        SshPrompts prompts = AskPass.Prompts(
            name => name switch { "SSH_ASKPASS" => program, "SSH_ASKPASS_REQUIRE" => "force", _ => null }, () => false, null)!;
        await prompts.KeyboardInteractive("u", "h", "", "", [new SshPrompt("safe \u202Eevil", false)], default);
        Assert.DoesNotContain("\u202E", File.ReadAllText(asked));
        Directory.Delete(directory, recursive: true);
    }

    [Fact]
    public void ExceptionMessagesCarryNoControlCharactersFromTheServer()
    {
        var error = new SshChannelOpenException("session", SshChannelOpenFailureReason.ConnectFailed, "\u001b]0;title\u0007");
        Assert.DoesNotContain('\u001b', error.Message);
    }
}
