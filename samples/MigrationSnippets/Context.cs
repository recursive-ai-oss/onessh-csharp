// Shows: nothing to run. These are the names the examples of the migration page take as given.
static partial class Snippets
{
    private static readonly SshConnection connection = null!;
    private static readonly SshClientSettings settings = null!;
    private static readonly CancellationToken cancellationToken = CancellationToken.None;
    private static readonly string password = "";
    private static readonly string passphrase = "";

    private static string LookUpFingerprint(string host, int port) => $"SHA256:{host}:{port}";
}
