using System;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Algorithms;
using RecursiveAI.OneSsh.Messages;

/// <summary>What the AOT and browser smoke apps both run.</summary>
internal static class Smoke
{
    public static string Run()
    {
        using var writer = new SshWriter();
        new ChannelRequestMessage(0, true, new SubsystemRequest("sftp")).Write(writer);
        var request = ChannelRequestMessage.Read(writer.Written);
        if (request.Request is not SubsystemRequest { Name: "sftp" })
        {
            throw new InvalidOperationException("the codec round trip failed");
        }

        SshAlgorithmPreferences offered = SshAlgorithms.Available(SshAlgorithms.Default(SshRole.Client));
        return $"ok: {offered.KeyExchange[0]}, {offered.HostKey.Length} host key algorithms, {offered.Ciphers.Length} ciphers";
    }
}
