using RecursiveAI.OneSsh.Client.Forwarding;

namespace RecursiveAI.OneSsh.Tests;

public class SocksHandshakeTests
{
    [Theory]
    [InlineData(new byte[] { 6 })]
    [InlineData(new byte[] { 5, 1, 2 })]
    [InlineData(new byte[] { 4, 2, 0, 80, 1, 2, 3, 4, 0 })]
    [InlineData(new byte[] { 4, 1, 0, 0, 1, 2, 3, 4, 0 })]
    [InlineData(new byte[] { 4, 1, 0, 80, 0, 0, 0, 1, 0, (byte)'a', (byte)' ', (byte)'b', 0 })]
    [InlineData(new byte[] { 4, 1, 0, 80, 0, 0, 0, 1, 0, 0 })]
    public void BadFirstMessagesAreRefused(byte[] input) => Assert.Equal(SocksStep.Refuse, new SocksHandshake().Read(input).Step);

    [Theory]
    [InlineData(new byte[] { 5, 2, 0, 1, 1, 2, 3, 4, 0, 80 }, 7)] // BIND
    [InlineData(new byte[] { 5, 1, 0, 9, 1, 2, 3, 4, 0, 80 }, 8)] // address type
    [InlineData(new byte[] { 5, 1, 0, 3, 0, 0, 80 }, 1)] // empty name
    [InlineData(new byte[] { 5, 1, 0, 3, 1, 0, 0, 80 }, 1)] // a name with a zero byte
    [InlineData(new byte[] { 5, 1, 0, 1, 1, 2, 3, 4, 0, 0 }, 1)] // port zero
    public void BadRequestsGetTheirReplyCode(byte[] request, int code)
    {
        var socks = new SocksHandshake();
        Assert.Equal(SocksStep.Reply, socks.Read([5, 1, 0]).Step);
        SocksResult result = socks.Read(request);
        Assert.Equal((SocksStep.Refuse, (byte)code), (result.Step, result.Reply![1]));
    }

    [Fact]
    public void EndlessUserIdsAndNamesAreRefusedAtTheirBound()
    {
        byte[] user = [4, 1, 0, 80, 0, 0, 0, 1, .. Enumerable.Repeat((byte)'u', 256)];
        Assert.Equal(SocksStep.Refuse, new SocksHandshake().Read(user).Step);
        byte[] name = [4, 1, 0, 80, 0, 0, 0, 1, 0, .. Enumerable.Repeat((byte)'n', 256)];
        Assert.Equal(SocksStep.Refuse, new SocksHandshake().Read(name).Step);
    }

    [Fact]
    public void BytesAfterTheRequestAreLeftForTheDestination()
    {
        byte[] input = [4, 1, 1, 187, 0, 0, 0, 9, 0, (byte)'h', 0, 1, 2, 3];
        SocksResult result = new SocksHandshake().Read(input);
        Assert.Equal((SocksStep.Connect, "h", 443, input.Length - 3), (result.Step, result.Host, result.Port, result.Consumed));
        for (int length = 0; length < result.Consumed; length++)
        {
            Assert.Equal(SocksStep.NeedMore, new SocksHandshake().Read(input.AsSpan(0, length)).Step);
        }
    }
}
