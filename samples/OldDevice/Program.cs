// Shows: reach an old device by naming the legacy algorithms it needs, and no others.
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Client;

if (args is not [string uri, string keyFile, string knownHosts, string command])
{
    Console.Error.WriteLine("usage: OldDevice ssh://user@host[:port] key-file known-hosts command");
    return 2;
}

// Added after the defaults, so a device that can do better still does. These are weak: keep them to the hosts that need them.
// A name this build cannot run (the Diffie-Hellman group, without a newer OneCrypto) is left out of the offer.
using SshPublicKeyCredential key = SshCredential.PrivateKeyFile(keyFile);
SshClientSettings settings = SshClientSettings.For(uri, SshHostKeyVerifiers.KnownHosts(knownHosts), key) with
{
    Algorithms = SshAlgorithms.Default(SshRole.Client)
        .Add("diffie-hellman-group14-sha1", "ssh-rsa", "aes128-cbc", "3des-cbc", "hmac-sha1"),
};

try
{
    await using SshConnection connection = await SshConnection.ConnectAsync(settings);
    SshResult result = await connection.RunAsync(command);
    Console.Write(result.StandardOutput);
    return result.ExitStatus ?? 255;
}
catch (SshNegotiationException e)
{
    // The message names what the device offers and what to add.
    Console.Error.WriteLine(e.Message);
    return 255;
}
