# Advisory regressions

One deterministic test for each published class of SSH weakness, written from the advisory, CVE and paper text only, or one
line on why the class cannot occur here. Tests are in this folder unless another file is named.

| Weakness (examples) | Test, or why it cannot occur |
|---|---|
| Terrapin and its relatives: packets put into or taken from the first key exchange (CVE-2023-48795) | `NothingCanBeSlippedIntoTheFirstKeyExchange`; sequence resets and the algorithm restriction without strict key exchange in `Transport/TransportTests.cs` |
| Injected extension information or login request, rogue session (CVE-2023-46445, -46446) | `NothingCanBeSlippedIntoTheFirstKeyExchange`, `TheUserAndServiceCannotChange` |
| Client skips the login: success sent to a server, channel or request before authentication (CVE-2018-10933, CVE-2018-1000805, CVE-2018-7750, CVE-2025-32433) | `AClientCannotSkipTheLogin` |
| `none` taken as success | `NoneIsRefusedByTheBuiltInAuthenticators` |
| Unasked or early success to a client | `AClientDoesNotTakeAnUnaskedSuccess` |
| Public key offered and not proved, or a key query taken as a login (CVE-2024-45337) | `AKeyOfferedAndNotProvedNeverLogsIn` |
| Failed signature check taken as passed (CVE-2023-2283) | `ABadSignatureNeverReachesTheApplication` |
| User or method switched part way; a step of a multi-step login skipped or repeated | `TheUserAndServiceCannotChange`, `ASecondStepCannotBeSidestepped`, `TheSameCredentialDoesNotPassTwice` |
| Unlimited guesses, keyboard-interactive rounds (CVE-2015-5600) | `GuessesPerConnectionAreFew` |
| Overlong passwords costing hash time (CVE-2016-6515) | `OverlongPasswordsNeverReachTheApplication` (`Authentication/ServerStateTests.cs`) |
| User names told apart by the reply (CVE-2016-6210, CVE-2018-15473) | `UnknownUserWrongKeyAndWrongPasswordLookTheSame` (`Authentication/ServerStateTests.cs`). Timing inside the application's own verifier is the application's |
| Packet length and padding abuse, integer overflow from them (CVE-2019-3855, CVE-2026-55200) | `AForgedPacketLengthOrPaddingIsRefused` |
| Huge counts in extension information, name lists, prompts (CVE-2019-3857, CVE-2019-3863, CVE-2026-55199) | `AHugeCountEndsTheConnectionAtOnce`, `AHugePromptCountIsAProtocolError` |
| Window overflow and underflow, data past the window | `AWindowCannotBeMadeToOverflow`, `DataBeyondTheWindowIsRefused` |
| Messages for channels that do not exist (CVE-2019-3862) | `AChannelThatDoesNotExistIsRefused` |
| Work and memory before login: pings (CVE-2025-26466), key exchanges (CVE-2016-8858), replies never read (CVE-2025-22869) | `PingsBeforeAuthenticationAreNotAnswered`, `KeyExchangesBeforeAuthenticationRunOut`, `RepliesNobodyReadsAreBounded` |
| Connection floods, one address shutting others out | `Flood/FloodTests.cs` |
| Signal handler race at the end of the login grace time (CVE-2024-6387) | Cannot occur: no signal handler runs protocol code; the grace time is a deadline passed to the single-threaded engine. `TheGraceTimeIsADeadlineNotAnInterrupt` |
| Compression bombs | `ADefaultServerOffersNoCompressionBeforeLogin`; `DelayedCompressionStartsAfterAuthentication`, `DecompressionOutputIsBounded` (`Transport/TransportTests.cs`) |
| Keystroke timing (the 2001 timing analysis; CVE-2024-39894 in OpenSSH's countermeasure) | `KeystrokeTimingTests` (`ParityTests.cs`): in a session with a terminal, a client sends what is typed at a fixed pace with chaff after it, when the server takes `ping@openssh.com`. It hides the intervals between keys, not that someone is typing. Passwords to log in are sent whole |
| Host key accepted without verification (CVE-2025-26465) | `AClientSendsNothingPastTheHandshakeWithoutAnAcceptedHostKey`. SSHFP records are not used |
| `known_hosts` mishaps: revoked keys, authority fallback, names that rewrite the file | `RevokedWinsAcrossFilesAndErrorsNameFileAndLine`, `ABadCertificateNeverFallsBackToThePlainKey`, `AHostNameThatWouldChangeTheFileIsNeverWritten` (`KnownHostsTests.cs`, `HostKeyVerifierTests.cs`) |
| scp client writes what the server names (CVE-2018-20685, CVE-2019-6111), hides it on the terminal (CVE-2019-6109, -6110) | `Scp/ScpHostileServerTests.cs`, `ScpAdvisoryTests.cs` |
| scp remote path run by the remote shell (CVE-2020-15778) | `RemotePathsAreQuotedForAPosixShell` (`Scp/ScpHostileServerTests.cs`) |
| Commands injected through host or user names (CVE-2023-51385, CVE-2025-61984, -61985) | `ANameThatWouldRunSomethingIsRefused`, `DestinationAdvisoryTests.cs` (`WindowsDestinationAdvisoryTests` needs Windows) |
| Commands injected through X11 forwarding's names (CVE-2016-3115) | `AnX11RequestCannotCarryACommand` |
| Forwarding left on although turned off (CVE-2025-32728); a server opening what was not asked for | `NoForwardingMeansNone`, `AServerCannotHelpItselfToTheClient` |
| Agent forwarding abused by the remote host (CVE-2023-38408) | The hole is in an agent loading libraries; nothing here loads one on request. Forwarding is off unless asked for, ends with the session, and binds the agent so that restricted keys stay restricted (`Forwarding/AgentForwardingTests.cs`) |
| Terminal spoofing by banners and prompts (CVE-2021-36367) | `ABannerIsShownWithoutItsControlCharactersUnlessLogLevelQuietsIt` (`Tool/`); the tool cleans prompts the same way. An application showing them itself must do likewise |
| Weak nonces in ECDSA signing (CVE-2024-31497) | Cannot occur here: signing is the platform's and OneCrypto's |
| Undocumented roaming, privilege separation and monitor bugs (CVE-2016-0777, CVE-2015-6563) | Cannot occur: no roaming, no privilege separation, no user switching |
