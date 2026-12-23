// Shows: upload a file and download it again with SCP, over one connection, with progress.
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Client;

if (args is not [string destination, string localFile, string remotePath, string copy])
{
    Console.Error.WriteLine("usage: CopyFiles [user@]host local-file remote-path local-copy");
    return 2;
}

// For a single copy, Ssh.UploadAsync and Ssh.DownloadAsync connect by themselves.
await using SshConnection connection = await Ssh.ConnectAsync(destination);
var options = new ScpOptions { Progress = new ProgressLine() };
await connection.UploadAsync(localFile, remotePath, options);
await connection.DownloadAsync(remotePath, copy, options);
return 0;

internal sealed class ProgressLine : IProgress<ScpProgress>
{
    public void Report(ScpProgress value) => Console.WriteLine($"{value.Path}: {value.TransferredBytes} of {value.Length} bytes");
}
