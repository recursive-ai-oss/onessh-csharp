// Shows: run a command in one line, reading your ssh configuration, known_hosts, keys and agent as ssh does.
using RecursiveAI.OneSsh;

if (args is not [string destination, string command])
{
    Console.Error.WriteLine("usage: RunCommand [user@]host command");
    return 2;
}

// The host key must already be in known_hosts. A non-zero exit is a result, not an exception.
SshResult result = await Ssh.RunAsync(destination, command);
Console.Write(result.StandardOutput);
Console.Error.Write(result.StandardError);
return result.ExitStatus ?? 255;
