# Android and iOS smoke

Proof that the client works in a real app. `Smoke/MobileSmoke.cs` is run by a small Android app and a small iOS app against
the OneSsh server in `Server`, on the machine that runs the emulator or simulator. It is not part of `OneSsh.slnx`, so a
normal build needs no mobile workload.

```
tests/Mobile/android.sh /some/scratch                                          # Linux with KVM and an Android SDK
tests/Mobile/install-dotnet.sh ios && tests/Mobile/ios.sh /some/scratch        # macOS with Xcode
```

Set `OneCryptoFeed` to build against a OneCrypto from a folder; the Android script runs both that build and the published
one. Each script prints one `PASS` or `FAIL` line per step and the algorithms that work on that system (each tried in a
connection of its own), and exits non-zero on any failure. Logs stay in the scratch directory.

The `mobile` workflow runs both against the published OneCrypto. It is started by hand or by a push to the branch
`check/mobile`.

The apps read no `~/.ssh`: they use explicit settings and a `known_hosts` in their own folder. A phone starts no processes
and has no console, so those calls throw `PlatformNotSupportedException`.
