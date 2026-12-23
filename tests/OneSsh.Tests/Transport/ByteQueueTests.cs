using System.Linq;
using RecursiveAI.OneSsh.Protocol;

namespace RecursiveAI.OneSsh.Tests.Transport;

public class ByteQueueTests
{
    [Fact]
    public void ABacklogNearlyFillingTheBufferMovesToALargerOneInOrder()
    {
        using var queue = new ByteQueue();
        byte[] data = Enumerable.Range(0, 8192).Select(i => (byte)(i % 251)).ToArray();
        queue.Append(data.AsSpan(0, 4000));
        queue.Consume(200);

        // 3800 unread and 400 more do not fit behind what was consumed without sliding almost the whole buffer.
        queue.Append(data.AsSpan(4000, 400));

        Assert.Equal(8192, queue.Capacity);
        Assert.Equal(data.AsSpan(200, 4200).ToArray(), queue.Written.ToArray());
    }

    [Fact]
    public void ASmallBacklogSlidesToTheFrontOfTheSameBuffer()
    {
        using var queue = new ByteQueue();
        byte[] data = Enumerable.Range(0, 8192).Select(i => (byte)(i % 251)).ToArray();
        queue.Append(data.AsSpan(0, 4000));
        queue.Consume(3000);
        queue.Append(data.AsSpan(4000, 1000));

        Assert.Equal(4096, queue.Capacity);
        Assert.Equal(data.AsSpan(3000, 2000).ToArray(), queue.Written.ToArray());
    }
}
