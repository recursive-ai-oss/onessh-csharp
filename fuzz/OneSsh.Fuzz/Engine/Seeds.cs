namespace OneSsh.Fuzz.Engine;

/// <summary>Starting scripts for the two engine targets: each takes the engine through one area, so that the fuzzer starts
/// from there and does not have to find the way itself. The byte layouts are those the targets read.</summary>
internal static class Seeds
{
    // Header bytes: shape, more, then the policy for a server and the packet protection for a client; a server takes the
    // protection from the upper bits of "more". Shape 0 is strict key exchange with everything up to the login done for the script.
    private const byte NonStrict = 1;
    private const byte Manual = 2;

    // Set on an operation so that nothing is delivered after it.
    private const byte Hold = 128;

    private static readonly byte[] Ignore = [2, 0, 0, 0, 0];
    private static readonly byte[] ServiceRequest = [5, 0, 0, 0, 12, .. "ssh-userauth"u8];

    public static IEnumerable<(string Name, byte[] Data)> Server()
    {
        // A session: open, accept, exec, reply, data both ways, consume, end of file, close.
        byte[] session =
        [
            9, 0, 2, 0, 0, 0, 0, 1, 0, 10, 0, 4, 4, 10, 0, 4, 3, 10, 0, 1, 0, 2, 0, 1, 11, 4, 0, 3, 0, 1, 0, 1, 4, 0, 1, 14, 1 | (3 << 3), 0, 12, 0, 0,
            12, 0, 1, 12, 0, 2,
        ];
        yield return ("session", [0, 0, 1, .. session]);
        yield return ("session-compressed-rekey", [64 | (1 << 4), 0, 1, .. session, 15, 1, 15, 0, 14, 1 | (7 << 3), 0]);

        // The same under each other packet protection, with and without strict key exchange, and across a rekey.
        for (int protection = 1; protection < Link.ProtectionCount; protection++)
        {
            foreach (byte shape in new byte[] { 0, NonStrict, 64 })
            {
                yield return ($"session-{protection}-{shape}", [shape, (byte)(protection << 1), 1, .. session, 15, 1, 15, 0, 14, 1 | (7 << 3), 0]);
            }
        }

        // Forwards, granted and not, and a forwarded channel back.
        yield return ("forwards",
        [
            0, 0, 3, 9, 1, 2, 1, 0, 3, 0, 9, 1, 2, 1, 0, 0, 0, 1, 0, 9, 2, 2, 2, 0, 0, 0, 9, 3, 2, 1, 5, 0, 0, 13, 0, 2, 1, 0, 3, 1,
            13, 2, 0, 0, 0, 3, 1, 14, 16, 0, 13, 1, 2, 1, 0, 9, 4, 2, 1, 0, 0, 0, 10, 0, 0, 0,
        ]);

        // A forced command, agent forwarding, and requests the policy does not grant.
        yield return ("forced", [0, 0, 4, 9, 0, 2, 0, 0, 0, 0, 1, 0, 10, 0, 0, 0, 10, 0, 6, 0, 10, 0, 3, 0, 2, 0, 1, 10, 0, 1, 0]);

        // Two-step login: a none that is refused, a signed key accepted in part, a method the second step does not allow, then
        // the password.
        yield return ("two-step",
        [
            0, 1, 1, 8, 0, 0, 7, 8, 0, 0, 0, 0, 5, 8, 0, 1, 2, 0, 2, 8, 0, 0, 3, 8, 0, 0, 1, 0, 0, 9, 0, 2, 0, 0, 0, 0,
        ]);

        // Before login: a bad signature, a query, host-based, prompts and a change of user.
        yield return ("before-login",
        [
            0, 1, 1, 8, 0, 0, 7, 8, 0, 3, 2, 8, 0, 0, 2, 0, 1, 8, 0, 2, 5, 8, 0, 0, 5, 0, 5, 8, 0, 0, 3, 0, 9, 8, 0, 1, 4,
            0, 5, 8, 3, 0, 1,
        ]);
        yield return ("early-channel", [0, 1, 1, 8, 0, 0, 7, 9, 0, 2, 0, 0, 0, 0, 10, 0, 0, 0]);
        yield return ("early-global", [0, 1, 1, 13, 0, 0, 1, 0, 9, 0, 2, 0, 0, 0, 0]);

        // The first key exchange, one packet at a time, with a message put into it.
        foreach (byte shape in new byte[] { Manual, Manual | NonStrict })
        {
            for (int steps = 0; steps < 8; steps++)
            {
                // That many packets delivered first, to the engine and the peer in turn.
                byte[] deliveries = steps == 0 ? []
                    : [5 | Hold, (byte)(steps - 1), .. Enumerable.Range(0, steps).Select(i => (byte)(1 - (i % 2)))];
                byte[] message = shape == Manual ? Ignore : [94, 0, 0, 0, 0, 0, 0, 0, 0];
                yield return ($"inject-{shape}-{steps}",
                    [shape, 1, 1, .. deliveries, 7 | Hold, (byte)message.Length, .. message, 5, 7, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0]);
            }
        }

        yield return ("manual", [Manual, 1, 1, 19, 0, 0, 0, 8, 0, 0, 7, 8, 0, 1, 2, 0, 0]);

        // Limits: more channels than allowed, a window overflow, a window overrun and output nobody reads.
        byte[] open = [9, 0, 2, 0, 0, 0, 0, 1, 0];
        byte[] unknown = [19, 8, 19, 8, 19, 8, 19, 8, 19, 8, 19, 8];
        yield return ("limits", [0, 0, 5, .. open, .. open, .. open, .. open, .. open, .. open, 11, 64, 0, 23]);
        yield return ("window-overflow", [0, 0, 5, .. open, 12, 0, 133, 12, 0, 133]);
        yield return ("unread", [0, 0, 1, .. open, 17, .. unknown, .. unknown, .. unknown, .. unknown, .. unknown, .. unknown]);
        yield return ("pushed", [0, 1, 1, 6, (byte)ServiceRequest.Length, .. ServiceRequest, 8, 0, 0, 1, 8 | Hold, 0, 0, 0, 18, 0, 0]);
    }

    public static IEnumerable<(string Name, byte[] Data)> Client()
    {
        // A session with data, requests, end of file and close.
        yield return ("session",
        [
            0, 0, 0, 14, 0, 0, 12, 0, 5 | (7 << 3), 14, 6, 0, 12, 0, 3, 14, 1, 0, 11, 4, 0, 3, 0, 1, 4, 0, 1, 10, 0, 0,
            12, 0, 1, 12, 0, 2,
        ]);

        for (int protection = 1; protection < Link.ProtectionCount; protection++)
        {
            foreach (byte shape in new byte[] { 0, NonStrict, 64 })
            {
                yield return ($"session-{protection}-{shape}",
                [
                    shape, 0, (byte)protection, 14, 0, 0, 12, 0, 5 | (7 << 3), 14, 6, 0, 12, 0, 3, 14, 1, 0, 11, 4, 0, 3, 0, 1, 4, 0, 1,
                    10, 0, 0, 15, 1, 15, 0, 14, 1 | (7 << 3), 0, 12, 0, 1, 12, 0, 2,
                ]);
            }
        }

        // Everything the client asks the server for, and everything a server might open, asked for or not.
        yield return ("forwards",
        [
            0, 0, 0, 14, 0, 0, 12, 0, 5, 14, 4, 0, 14, 5 | 16, 0, 14, 7, 0, 13, 3, 14, 8, 0, 13, 3,
            9, 0, 2, 4, 0, 0, 9, 1, 2, 5, 0, 0, 9, 2, 2, 3, 0, 0, 1, 0, 9, 3, 2, 2, 0, 0, 13, 0, 13, 1, 3, 0,
        ]);
        yield return ("unasked", [0, 0, 0, 9, 0, 2, 0, 0, 0, 9, 1, 2, 3, 0, 0, 9, 2, 2, 4, 0, 0, 9, 3, 2, 5, 0, 0]);

        // Every authentication answer, each where the client can take it, then a success.
        yield return ("login",
        [
            0, 1, 0, 8, 6, 0, 8, 5, 0, 8, 3, 0, 8, 1, 0, 8, 2, 0, 8, 1, 0, 8, 4 | (2 << 3), 0, 8, 1, 0, 8, 0, 0,
            9, 0, 2, 0, 0, 0,
        ]);
        yield return ("early-success", [0, 1, 0, 8, 0, 0]);
        yield return ("early-open", [0, 1, 0, 9, 0, 2, 4, 0, 0]);
        yield return ("rekey", [64, 0, 0, 15, 1, 15, 0, 14, 0, 0, 12, 0, 5, 14, 1 | (7 << 3), 0, 16, 4]);

        foreach (byte shape in new byte[] { Manual, Manual | NonStrict })
        {
            for (int steps = 0; steps < 8; steps++)
            {
                // That many packets delivered first, to the engine and the peer in turn.
                byte[] deliveries = steps == 0 ? []
                    : [5 | Hold, (byte)(steps - 1), .. Enumerable.Range(0, steps).Select(i => (byte)(1 - (i % 2)))];
                byte[] message = shape == Manual ? Ignore : [94, 0, 0, 0, 0, 0, 0, 0, 0];
                yield return ($"inject-{shape}-{steps}",
                    [shape, 1, 0, .. deliveries, 7 | Hold, (byte)message.Length, .. message, 5, 7, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0]);
            }
        }
    }
}
