namespace RecursiveAI.OneSsh.Protocol;

/// <summary>Something the engine reports. Read events with <see cref="SshEngine.TryReadEvent"/>. An event and any memory it holds is
/// valid until the next call to <see cref="SshEngine.TryReadEvent"/> or <see cref="SshEngine.Receive"/>; copy what you keep. Events that
/// ask for a decision say which engine method answers them. Until a host key, signature or authentication question is answered the
/// engine processes no further input; channel opens and channel or global requests do not hold input back.</summary>
public abstract class SshEvent
{
    private protected SshEvent()
    {
    }
}
