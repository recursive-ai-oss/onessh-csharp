using System.Diagnostics.CodeAnalysis;
using RecursiveAI.OneSsh.Messages;
using RecursiveAI.OneSsh.Protocol;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneSsh.Runtime;

/// <summary>What the runtime and the client ask of an <see cref="SshEngine"/>, so that both can be driven by a scripted engine in
/// tests. Every member has the meaning of the engine member of the same name.</summary>
internal interface IProtocolEngine : IDisposable
{
    SshEnginePhase Phase { get; }

    bool IsInputPaused { get; }

    TimeSpan? NextDeadline { get; }

    ReadOnlyMemory<byte> Output { get; }

    void Start(TimeSpan now);

    void Receive(ReadOnlySpan<byte> data, TimeSpan now);

    void ReceiveEndOfStream(TimeSpan now);

    void Advance(TimeSpan now);

    void ConsumeOutput(int count);

    bool TryReadEvent([NotNullWhen(true)] out SshEvent? sshEvent);

    void Disconnect(SshDisconnectReason reason, string description);

    uint OpenChannel(ChannelOpenData data);

    void RejectChannel(uint channel, SshChannelOpenFailureReason reason);

    // Only a server is asked for what follows, so a scripted client engine need not provide it.
    void RejectChannel(uint channel, SshChannelOpenFailureReason reason, string description) => RejectChannel(channel, reason);

    void AcceptChannel(uint channel) => throw new NotSupportedException();

    void AcceptAuthentication(SshSessionPolicy policy, bool allowAbsentUser) => throw new NotSupportedException();

    void AcceptPublicKey() => throw new NotSupportedException();

    void AcceptPartialAuthentication(IReadOnlyList<string> remainingMethods) => throw new NotSupportedException();

    void RejectAuthentication() => throw new NotSupportedException();

    void SendPrompts(string name, string instruction, IReadOnlyList<SshPrompt> prompts) => throw new NotSupportedException();

    void RequirePasswordChange(string prompt) => throw new NotSupportedException();

    void SendChannelRequest(uint channel, ChannelRequest request, bool wantReply);

    // A scripted engine need not carry a server's announcements.
    void SendGlobalRequest(GlobalRequest request, bool wantReply)
    {
    }

    void ReplyToChannelRequest(uint channel, bool success);

    void ReplyToGlobalRequest(bool success);

    // Sends a global request that wants a reply. Only forwarding asks for this.
    void SendGlobalRequest(GlobalRequest request) => throw new NotSupportedException();

    ReadOnlyMemory<byte> SessionId => default;

    ReadOnlyMemory<byte> ServerHostKey => default;

    ReadOnlyMemory<byte> HostKeySignature => default;

    // Only a server replies with data: the port chosen for a forward on port 0.
    void ReplyToGlobalRequest(bool success, ReadOnlySpan<byte> responseData) => ReplyToGlobalRequest(success);

    int SendData(uint channel, ReadOnlySpan<byte> data, uint? extendedDataType);

    void ConsumeData(uint channel, int count);

    void SendEof(uint channel);

    void CloseChannel(uint channel);

    void AcceptHostKey();

    void RejectHostKey(SshHostKeyException error);

    void ProvideSignature(ReadOnlySpan<byte> signatureBlob);

    void FailSignature();

    void ProvidePassword(ReadOnlySpan<byte> password);

    void ProvideNewPassword(ReadOnlySpan<byte> oldPassword, ReadOnlySpan<byte> newPassword);

    void RespondToPrompts(IReadOnlyList<byte[]> responses);

    void SkipCredential();

    void SkipCredential(string reason) => SkipCredential();

    void ProvideGssapiToken(ReadOnlySpan<byte> outputToken, bool complete, ReadOnlySpan<byte> mic) => throw new NotSupportedException();

    void AcceptGssapiToken(ReadOnlySpan<byte> outputToken, bool complete) => throw new NotSupportedException();

    void CompleteGssapi(string principalName) => throw new NotSupportedException();

    void FailGssapi(string reason) => throw new NotSupportedException();
}

/// <summary>The real engine behind <see cref="IProtocolEngine"/>.</summary>
internal sealed class EngineAdapter(SshEngine engine) : IProtocolEngine
{
    public SshEngine Engine { get; } = engine;

    public SshEnginePhase Phase => Engine.Phase;

    public bool IsInputPaused => Engine.IsInputPaused;

    public TimeSpan? NextDeadline => Engine.NextDeadline;

    public ReadOnlyMemory<byte> Output => Engine.Output;

    public void Start(TimeSpan now) => Engine.Start(now);

    public void Receive(ReadOnlySpan<byte> data, TimeSpan now) => Engine.Receive(data, now);

    public void ReceiveEndOfStream(TimeSpan now) => Engine.ReceiveEndOfStream(now);

    public void Advance(TimeSpan now) => Engine.Advance(now);

    public void ConsumeOutput(int count) => Engine.ConsumeOutput(count);

    public bool TryReadEvent([NotNullWhen(true)] out SshEvent? sshEvent) => Engine.TryReadEvent(out sshEvent);

    public void Disconnect(SshDisconnectReason reason, string description) => Engine.Disconnect(reason, description);

    public uint OpenChannel(ChannelOpenData data) => Engine.OpenChannel(data);

    public void AcceptChannel(uint channel) => Engine.AcceptChannel(channel);

    public void RejectChannel(uint channel, SshChannelOpenFailureReason reason) => Engine.RejectChannel(channel, reason);

    public void RejectChannel(uint channel, SshChannelOpenFailureReason reason, string description) =>
        Engine.RejectChannel(channel, reason, description);

    public void AcceptAuthentication(SshSessionPolicy policy, bool allowAbsentUser) => Engine.AcceptAuthentication(policy, allowAbsentUser);

    public void AcceptPublicKey() => Engine.AcceptPublicKey();

    public void AcceptPartialAuthentication(IReadOnlyList<string> remainingMethods) => Engine.AcceptPartialAuthentication(remainingMethods);

    public void RejectAuthentication() => Engine.RejectAuthentication();

    public void SendPrompts(string name, string instruction, IReadOnlyList<SshPrompt> prompts) => Engine.SendPrompts(name, instruction, prompts);

    public void RequirePasswordChange(string prompt) => Engine.RequirePasswordChange(prompt);

    public void SendChannelRequest(uint channel, ChannelRequest request, bool wantReply) => Engine.SendChannelRequest(channel, request, wantReply);

    public void SendGlobalRequest(GlobalRequest request, bool wantReply) => Engine.SendGlobalRequest(request, wantReply);

    public void ReplyToChannelRequest(uint channel, bool success) => Engine.ReplyToChannelRequest(channel, success);

    public void ReplyToGlobalRequest(bool success) => Engine.ReplyToGlobalRequest(success);

    public void SendGlobalRequest(GlobalRequest request) => Engine.SendGlobalRequest(request, wantReply: true);

    public ReadOnlyMemory<byte> SessionId => Engine.SessionId;

    public ReadOnlyMemory<byte> ServerHostKey => Engine.ServerHostKey;

    public ReadOnlyMemory<byte> HostKeySignature => Engine.HostKeySignature;

    public void ReplyToGlobalRequest(bool success, ReadOnlySpan<byte> responseData) => Engine.ReplyToGlobalRequest(success, responseData);

    public int SendData(uint channel, ReadOnlySpan<byte> data, uint? extendedDataType) => Engine.SendData(channel, data, extendedDataType);

    public void ConsumeData(uint channel, int count) => Engine.ConsumeData(channel, count);

    public void SendEof(uint channel) => Engine.SendEof(channel);

    public void CloseChannel(uint channel) => Engine.CloseChannel(channel);

    public void AcceptHostKey() => Engine.AcceptHostKey();

    public void RejectHostKey(SshHostKeyException error) => Engine.RejectHostKey(error);

    public void ProvideSignature(ReadOnlySpan<byte> signatureBlob) => Engine.ProvideSignature(signatureBlob);

    public void FailSignature() => Engine.FailSignature();

    public void ProvidePassword(ReadOnlySpan<byte> password) => Engine.ProvidePassword(password);

    public void ProvideNewPassword(ReadOnlySpan<byte> oldPassword, ReadOnlySpan<byte> newPassword) => Engine.ProvideNewPassword(oldPassword, newPassword);

    public void RespondToPrompts(IReadOnlyList<byte[]> responses) => Engine.RespondToPrompts(responses);

    public void SkipCredential() => Engine.SkipCredential();

    public void SkipCredential(string reason) => Engine.SkipCredential(reason);

    public void ProvideGssapiToken(ReadOnlySpan<byte> outputToken, bool complete, ReadOnlySpan<byte> mic) =>
        Engine.ProvideGssapiToken(outputToken, complete, mic);

    public void AcceptGssapiToken(ReadOnlySpan<byte> outputToken, bool complete) => Engine.AcceptGssapiToken(outputToken, complete);

    public void CompleteGssapi(string principalName) => Engine.CompleteGssapi(principalName);

    public void FailGssapi(string reason) => Engine.FailGssapi(reason);

    public void Dispose() => Engine.Dispose();
}
