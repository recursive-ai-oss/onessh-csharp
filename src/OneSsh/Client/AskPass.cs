using System.Diagnostics;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

using RecursiveAI.OneSsh.Runtime;

namespace RecursiveAI.OneSsh.Client;

/// <summary>The program <c>SSH_ASKPASS</c> names, asked what <c>ssh</c> would ask it (ssh(1), ENVIRONMENT). It gets the question as
/// its only argument and prints the answer on a line; a non-zero exit gives up.</summary>
internal static class AskPass
{
    private const int MaxAnswerBytes = 1024;
    private const int MaxQuestionLength = 2048;

    /// <summary>Questions answered by the program, or null when <c>ssh</c> would not run one: none is named,
    /// <c>SSH_ASKPASS_REQUIRE</c> is <c>never</c>, or it is not <c>force</c> and there is no display, or there is a terminal to ask
    /// on and it is not <c>prefer</c> (observed against OpenSSH 10.6).</summary>
    /// <param name="variable">One environment variable, or null.</param>
    /// <param name="hasTerminal">Whether this process has a terminal.</param>
    /// <param name="notice">Told when the program cannot be run.</param>
    public static SshPrompts? Prompts(Func<string, string?> variable, Func<bool> hasTerminal, Action<string>? notice)
    {
        if (OperatingSystem.IsBrowser() || variable("SSH_ASKPASS") is not { Length: > 0 } program)
        {
            return null;
        }

        string require = variable("SSH_ASKPASS_REQUIRE")?.ToLowerInvariant() ?? "";
        if (require == "never")
        {
            return null;
        }

        if (require != "force")
        {
            bool display = !string.IsNullOrEmpty(variable("DISPLAY")) || !string.IsNullOrEmpty(variable("WAYLAND_DISPLAY"));
            if (!display || (require != "prefer" && hasTerminal()))
            {
                return null;
            }
        }

        // Once the program has failed or been dismissed, the same question is not put again.
        var givenUp = new HashSet<string>();

        async Task<byte[]?> AskAsync(string question, CancellationToken cancellationToken)
        {
            lock (givenUp)
            {
                if (givenUp.Contains(question))
                {
                    return null;
                }
            }

            byte[]? answer = await RunAsync(program, variable("PATH"), question, notice, cancellationToken).ConfigureAwait(false);
            if (answer is null)
            {
                lock (givenUp)
                {
                    givenUp.Add(question);
                }
            }

            return answer;
        }

        async ValueTask<char[]?> AskTextAsync(string question, CancellationToken cancellationToken)
        {
            byte[]? answer = await AskAsync(question, cancellationToken).ConfigureAwait(false);
            if (answer is null || answer.Length == 0)
            {
                return null;
            }

            char[] text = Encoding.UTF8.GetChars(answer);
            CryptographicOperations.ZeroMemory(answer);
            return text;
        }

        return new SshPrompts
        {
            // Only the word yes or the key's own fingerprint accepts: anything else a program prints refuses the key.
            ConfirmHostKey = async (context, cancellationToken) =>
            {
                string name = context.Port == 22 ? context.Host : $"[{context.Host}]:{context.Port}";
                byte[]? typed = await AskAsync(
                    $"The authenticity of host '{Clean(name)}' can't be established.\n"
                    + $"{Clean(context.HostKey.TypeName)} key fingerprint is {context.HostKey.Fingerprint}.\n"
                    + "Are you sure you want to continue connecting (yes/no/[fingerprint])? ",
                    cancellationToken).ConfigureAwait(false);
                if (typed is null)
                {
                    return false;
                }

                string answer = Encoding.UTF8.GetString(typed).Trim();
                return answer.Equals("yes", StringComparison.OrdinalIgnoreCase) || answer == context.HostKey.Fingerprint;
            },
            Passphrase = (path, cancellationToken) => AskTextAsync($"Enter passphrase for key '{Clean(path)}': ", cancellationToken),
            Pin = (token, lastTry, cancellationToken) => AskTextAsync(
                $"Enter PIN for '{Clean(token)}'{(lastTry ? " (a wrong one locks it)" : "")}: ", cancellationToken),
            Password = async (user, host, cancellationToken) =>
                await AskAsync($"{Clean(user)}@{Clean(host)}'s password: ", cancellationToken).ConfigureAwait(false)
                    ?? throw new OperationCanceledException("SSH_ASKPASS gave no password."),
            KeyboardInteractive = async (user, host, name, instruction, prompts, cancellationToken) =>
            {
                var answers = new List<byte[]>();
                foreach (var prompt in prompts)
                {
                    // The text is the server's: the user and host in front say who asks.
                    answers.Add(await AskAsync($"({Clean(user)}@{Clean(host)}) {Clean(prompt.Prompt)}", cancellationToken).ConfigureAwait(false)
                        ?? throw new OperationCanceledException("SSH_ASKPASS gave no answer."));
                }

                return answers;
            },
            Notice = notice,
        };
    }

    // Text a server chose may be in a question: only the line break of the characters that move, hide or reorder text stays.
    private static string Clean(string text)
    {
        string bounded = text.Length > MaxQuestionLength ? text[..MaxQuestionLength] : text;
        return ServerText.Clean(bounded, lines: true, replacement: ' ');
    }

    // A batch file's arguments are read again by cmd.exe, which does not follow the quoting they were passed with, and a question
    // may hold text a server chose. What cmd.exe acts on is blanked.
    internal static string ForBatchFile(string question) =>
        string.Concat(question.Select(static c => c is '"' or '%' or '!' or '^' or '&' or '|' or '<' or '>' or '(' or ')' or '\r' or '\n' ? ' ' : c));

    private static async Task<byte[]?> RunAsync(
        string program, string? search, string question, Action<string>? notice, CancellationToken cancellationToken)
    {
        if (OperatingSystem.IsBrowser() || OperatingSystem.IsIOS() || OperatingSystem.IsTvOS())
        {
            return null;
        }

        // A bare name is looked up in PATH only, as ssh does; Process.Start would look in the current directory first.
        string? path = program.Contains('/', StringComparison.Ordinal) || program.Contains(Path.DirectorySeparatorChar, StringComparison.Ordinal)
            ? program
            : (search ?? "").Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries)
                .Where(Path.IsPathFullyQualified)
                .Select(d => Path.Combine(d, program))
                .FirstOrDefault(File.Exists);
        using var process = new Process();
        try
        {
            if (path is null)
            {
                throw new FileNotFoundException("It is not in PATH.");
            }

            string argument = OperatingSystem.IsWindows()
                && (path.EndsWith(".cmd", StringComparison.OrdinalIgnoreCase) || path.EndsWith(".bat", StringComparison.OrdinalIgnoreCase))
                ? ForBatchFile(question)
                : question;
            process.StartInfo = new ProcessStartInfo(Path.GetFullPath(path), [argument])
            {
                UseShellExecute = false,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
            };
            process.Start();
        }
        catch (Exception ex) when (ex is IOException or System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            notice?.Invoke($"The SSH_ASKPASS program {program} could not be run: {ex.Message}");
            return null;
        }

        byte[] buffer = new byte[MaxAnswerBytes + 1];
        try
        {
            process.StandardInput.Close();
            Stream output = process.StandardOutput.BaseStream;
            int length = 0;
            int end = -1;
            while (end < 0 && length < buffer.Length)
            {
                int read = await output.ReadAsync(buffer.AsMemory(length), cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                length += read;
                end = buffer.AsSpan(0, length).IndexOfAny((byte)'\r', (byte)'\n');
            }

            if (end < 0 && length > MaxAnswerBytes)
            {
                Kill(process);
                return null;
            }

            await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
            return process.ExitCode == 0 ? buffer.AsSpan(0, end < 0 ? length : end).ToArray() : null;
        }
        catch (IOException)
        {
            Kill(process);
            return null;
        }
        catch (OperationCanceledException)
        {
            Kill(process);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    [System.Runtime.Versioning.UnsupportedOSPlatform("browser")]
    [System.Runtime.Versioning.UnsupportedOSPlatform("ios")]
    [System.Runtime.Versioning.UnsupportedOSPlatform("tvos")]
    private static void Kill(Process process)
    {
        try
        {
            process.Kill(entireProcessTree: true);
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or AggregateException)
        {
            // It has ended already.
        }
    }
}
