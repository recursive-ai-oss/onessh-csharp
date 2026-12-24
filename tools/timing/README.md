# Timing checks

Times the opening of received packets, for each kind of packet protection, in the style of dudect. What is compared:

- **tag comparison:** a tag wrong in its first byte against one wrong in its last;
- **padding not looked at before the tag:** packets failing their tag, with a possible and an impossible `padding_length`, with
  new keys, IV and packet contents for every measurement, so that `padding_length` is all that sets the classes apart;
- **packet length** (`aes128-cbc` with a MAC over the plaintext): known not to be equalised ([transport](../../docs/transport.md)),
  so it must show;
- **control:** a comparison that stops at the first unequal byte. It must show, or the run proves nothing.

```
tools/timing/run.sh OUTPUT_DIRECTORY                 # 200,000 measurements a target
tools/timing/run.sh OUTPUT_DIRECTORY --only chacha   # one protection, and the control
tools/timing/run.sh OUTPUT_DIRECTORY --padding-keys 6 --n 1000000
```

The last form asks whether a difference in the CBC padding check is about padding. Keys and packets are fixed within a run,
and each set of keys times `padding_length` 4 against 255, 4 against 5 (both possible) and 4 against 4 (the same input). Only a
difference between the first pair that keeps its direction over the sets, and does not show in the other two, is about
padding.

A target passes when the largest absolute t stays under 4.5. The signed columns are class 1 minus class 0. The exit status is 0 only when every check passes and every known
difference shows. Numbers count as evidence only from a quiet machine with nothing else running on it, twice over. The
constant-time behaviour of the primitives themselves is OneCrypto's to show; AES-GCM's comparison is the platform's.
