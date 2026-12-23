# Timing checks

Times the opening of received packets, for each kind of packet protection, in the style of dudect. What is compared:

- **tag comparison:** a tag wrong in its first byte against one wrong in its last;
- **padding not looked at before the tag:** packets failing their tag, with a possible and an impossible `padding_length`;
- **packet length** (`aes128-cbc` with a MAC over the plaintext): known not to be equalised ([transport](../../docs/transport.md)),
  so it must show;
- **control:** a comparison that stops at the first unequal byte. It must show, or the run proves nothing.

```
tools/timing/run.sh OUTPUT_DIRECTORY                 # 200,000 measurements a target
tools/timing/run.sh OUTPUT_DIRECTORY --only chacha   # one protection, and the control
```

A target passes when the largest absolute t stays under 4.5. The exit status is 0 only when every check passes and every known
difference shows. Numbers count as evidence only from a quiet machine with nothing else running on it, twice over. The
constant-time behaviour of the primitives themselves is OneCrypto's to show; AES-GCM's comparison is the platform's.
