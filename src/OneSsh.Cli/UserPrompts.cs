using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneSsh.Client;
using RecursiveAI.OneSsh.Terminal;

namespace RecursiveAI.OneSsh.Cli;

/// <summary>The questions of a login, asked on the controlling terminal as <c>ssh</c> asks them, whatever standard input and
/// output are redirected to.</summary>
internal static class UserPrompts
{
    private const int MaxAnswerBytes = 1024;

    /// <summary>The program <c>SSH_ASKPASS</c> names when <c>ssh</c> would run it, else the terminal. Null when there is neither:
    /// nothing is then asked, and what needed an answer fails.</summary>
    public static SshPrompts? Create()
    {
        if (SshPrompts.FromAskPass(Report.Warning) is { } program)
        {
            return program;
        }

        using (SshConsole? terminal = OpenTerminal())
        {
            if (terminal is null)
            {
                return null;
            }
        }

        return new SshPrompts
        {
            ConfirmHostKey = ConfirmHostKeyAsync,
            Notice = Report.Warning,
            Pin = async (token, lastTry, cancellationToken) =>
            {
                byte[]? typed = await AskAsync(
                    $"Enter PIN for '{Report.Clean(token)}'{(lastTry ? " (a wrong one locks it)" : "")}: ", echo: false, cancellationToken)
                    .ConfigureAwait(false);
                if (typed is null || typed.Length == 0)
                {
                    return null;
                }

                char[] pin = Encoding.UTF8.GetChars(typed);
                CryptographicOperations.ZeroMemory(typed);
                return pin;
            },
            Passphrase = async (path, cancellationToken) =>
            {
                byte[]? typed = await AskAsync($"Enter passphrase for key '{Report.Clean(path)}': ", echo: false, cancellationToken)
                    .ConfigureAwait(false);

                // As ssh, an empty passphrase passes the key over.
                if (typed is null || typed.Length == 0)
                {
                    return null;
                }

                char[] passphrase = Encoding.UTF8.GetChars(typed);
                CryptographicOperations.ZeroMemory(typed);
                return passphrase;
            },
            Password = async (user, host, cancellationToken) =>
                await AskAsync($"{Report.Clean(user)}@{Report.Clean(host)}'s password: ", echo: false, cancellationToken)
                    .ConfigureAwait(false) ?? [],
            KeyboardInteractive = async (user, host, name, instruction, prompts, cancellationToken) =>
            {
                Show(name);
                Show(instruction);
                var answers = new List<byte[]>();
                foreach (var prompt in prompts)
                {
                    // Says who asks: the text is the server's and could pose as a local question.
                    answers.Add(await AskAsync(
                        $"({Report.Clean(user)}@{Report.Clean(host)}) {Report.Clean(prompt.Prompt, lines: true).Replace("\n", "\r\n", StringComparison.Ordinal)}",
                        prompt.Echo, cancellationToken).ConfigureAwait(false) ?? []);
                }

                return answers;
            },
        };
    }

    private static void Show(string text)
    {
        if (text.Length > 0)
        {
            Report.Note(Report.Clean(text, lines: true).Replace("\n", "\r\n", StringComparison.Ordinal));
        }
    }

    private static SshConsole? OpenTerminal()
    {
        try
        {
            return SshConsole.OpenTerminal();
        }
        catch (PlatformNotSupportedException)
        {
            return null;
        }
    }

    private static async ValueTask<bool> ConfirmHostKeyAsync(SshHostKeyContext context, CancellationToken cancellationToken)
    {
        string name = context.Port == 22 ? context.Host : $"[{context.Host}]:{context.Port}";
        string question = $"The authenticity of host '{Report.Clean(name)}' can't be established.\r\n"
            + $"{Report.Clean(context.HostKey.TypeName)} key fingerprint is {context.HostKey.Fingerprint}.\r\n"
            + "Are you sure you want to continue connecting (yes/no/[fingerprint])? ";
        while (true)
        {
            byte[]? typed = await AskAsync(question, echo: true, cancellationToken).ConfigureAwait(false);
            string answer = typed is null ? "no" : Encoding.UTF8.GetString(typed).Trim();
            if (answer.Equals("yes", StringComparison.OrdinalIgnoreCase) || answer == context.HostKey.Fingerprint)
            {
                Report.Warning($"Permanently added '{name}' ({context.HostKey.TypeName}) to the list of known hosts.");
                return true;
            }

            if (answer.Equals("no", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            question = "Please type 'yes', 'no' or the fingerprint: ";
        }
    }

    // What was typed up to Enter; null at end of input. The console is raw while it waits, so nothing is echoed that this does not
    // echo, and it is restored however the process ends.
    private static async Task<byte[]?> AskAsync(string question, bool echo, CancellationToken cancellationToken)
    {
        using SshConsole terminal = OpenTerminal() ?? throw new IOException("The terminal is gone.");
        if (!terminal.EnterRawMode(cancellationToken))
        {
            throw new IOException("The terminal cannot be read without echo.");
        }

        terminal.Error.Write(Encoding.UTF8.GetBytes(question));
        byte[] answer = new byte[MaxAnswerBytes];
        byte[] read = new byte[256];
        int length = 0;
        try
        {
            while (true)
            {
                int count = await terminal.Input.ReadAsync(read, cancellationToken).ConfigureAwait(false);
                if (count == 0)
                {
                    return null;
                }

                for (int i = 0; i < count; i++)
                {
                    byte c = read[i];
                    switch (c)
                    {
                        case (byte)'\r' or (byte)'\n':
                            terminal.Error.Write("\r\n"u8);
                            return answer[..length];
                        case 3:
                            // Ctrl+C: nothing has been changed yet that would need undoing.
                            terminal.Error.Write("\r\n"u8);
                            terminal.Restore();
                            Environment.Exit(Program.Failed);
                            break;
                        case 4 when length == 0:
                            terminal.Error.Write("\r\n"u8);
                            return null;
                        case 8 or 127:
                            if (length > 0)
                            {
                                // A whole UTF-8 character: its continuation bytes, then its first.
                                while (length > 1 && (answer[length - 1] & 0xC0) == 0x80)
                                {
                                    length--;
                                }

                                length--;
                                if (echo)
                                {
                                    terminal.Error.Write("\b \b"u8);
                                }
                            }

                            break;
                        case 21:
                            while (length > 0)
                            {
                                if ((answer[--length] & 0xC0) != 0x80 && echo)
                                {
                                    terminal.Error.Write("\b \b"u8);
                                }
                            }

                            break;
                        default:
                            if (c >= 32 && length < answer.Length)
                            {
                                answer[length++] = c;
                                if (echo)
                                {
                                    terminal.Error.Write(read.AsSpan(i, 1));
                                }
                            }

                            break;
                    }
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(answer);
            CryptographicOperations.ZeroMemory(read);
        }
    }
}
