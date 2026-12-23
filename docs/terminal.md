# Terminals, processes and the console

`RecursiveAI.OneSsh.Terminal` is the operating-system side of sessions: `SshProcessBackend` starts a server's shells and commands,
`SshConsole` handles the user's own terminal for a client shell. In a browser and on mobile systems both throw
`PlatformNotSupportedException`. Processes run as the user of the calling process; nothing switches users, and no login records are
written.

## Starting a process

On Linux and macOS a process is started with `posix_spawn`, never with `fork`. A forked child of a multithreaded process has only
the calling thread; locks held by the others stay held, so managed code cannot safely run there, and the .NET runtime is always
multithreaded. With `posix_spawn` all the child-side work is done by the C library (Linux) or the kernel (macOS).

- The child leads a new session (`setsid`). With a pseudo-terminal, the parent opens it (`posix_openpt`), sets its modes and size,
  and the child opens it again by name as descriptor 0, which makes it the controlling terminal.
- All signals start at their default and none blocked.
- No other descriptor is inherited: `posix_spawn_file_actions_addclosefrom_np` on Linux (glibc 2.34; on older libraries the
  descriptors open at that moment are closed one by one, so one opened during the start could slip through) and
  `POSIX_SPAWN_CLOEXEC_DEFAULT` on macOS. Setting the working directory needs glibc 2.29.
- Without a command the shell is a login shell (`-` before its name). A command runs as `shell -c command`, byte for byte.

On Windows the process is created suspended, put in a job object that ends with its handle, and resumed. With a terminal it is on a
pseudoconsole (ConPTY); without one, on three pipes, which are the only handles it inherits. The shell is `%ComSpec%`; a command
runs as `cmd.exe /d /s /c "command"` and must be UTF-8. A pseudoconsole is at most 2048 by 2048.

A limit on Windows: the handles a new process is given are inheritable while it is being created. A process that the application
itself starts at that moment, inheriting handles without naming which, can receive a session's pipes and hold them open.

## Environment and directory

Nothing of the server's environment is passed on by accident. A process gets `SshProcessBackendOptions.BaseEnvironment`, then the
request's variables, then `TERM` from the terminal request. The default base is `HOME`, `USER`, `LOGNAME`, `SHELL` and a fixed
`PATH` on Unix, and on Windows the block the system builds for a new logon of the user (`CreateEnvironmentBlock`). The default
directory is the account's home, or `/` when it does not exist.

## Terminal modes

On Unix the modes of RFC 4254 section 8 and IUTF8 (RFC 8160) are applied to the pseudo-terminal, and read from the client's
terminal. Modes a system lacks are ignored: VDSUSP and VSTATUS exist on macOS only; VSWTCH, IUCLC, XCASE and OLCUC on Linux only.
A control character of 255 disables it. Linux pseudo-terminals keep their own character size and parity. On Windows the received
modes are ignored (a pseudoconsole has none) and the console sends only IUTF8.

## Streams, end and exit

- With a terminal, `StandardOutput` carries all output and `StandardError` is empty.
- Disposing `StandardInput` ends the input of a process on pipes. A terminal has no end of input, so it stays open: the same was
  observed of OpenSSH's server (10.6), where `cat` on a terminal does not end when the client's input does.
- `WaitForExitAsync` completes when the started process exits. The output ends when everything holding it has closed it, and at the
  latest shortly after the exit: once it has been quiet for 200 ms, after `OutputDrainTimeout` (2 s), or after 1 MiB more. Time
  spent waiting for a slow reader does not count. So a background command holding the output never holds the session (OpenSSH's
  server waits for it when there is no terminal).
- A process that closes its output and keeps running ends the output at once; the session stays until it exits or is disposed.
- An exit by signal is reported by its SSH name, or as `SIGn@recursiveai.org` when it has none (RFC 4254 section 6.10).

## Signals and resizing

`Signal` takes the names of RFC 4254 section 6.10 (ABRT, ALRM, FPE, HUP, ILL, INT, KILL, PIPE, QUIT, SEGV, TERM, USR1, USR2).
With a terminal it goes to the foreground process group, otherwise to the process's group. A `break` (RFC 4335) is refused: there is
no serial line. Windows has no signals: only `KILL` is accepted and ends the job; the rest are refused rather than imitated. Ctrl+C
typed by a client into a pseudoconsole works as typed. A resize with a zero dimension is ignored.

## What disposing ends

Unix: every process in the session the child leads, background jobs in their own groups included, gets `SIGHUP` and `SIGCONT`, the
terminal is closed, and after `HangupGracePeriod` (2 s) whatever is left gets `SIGKILL`. This includes commands started with
`nohup`; set `KillRemainingProcesses` to false to send only the hangup. A process that started a session of its own (`setsid`,
daemons) has left and is not touched. Nothing outside the session is signalled: the started process is not reaped until it is
disposed, so its identifier cannot be reused in the meantime. Disposing does this even when the process has already exited, so a
session's leftovers end with the session.

Windows: the pseudoconsole is closed (its hangup), or the input of a process on pipes, and after the grace period the job is
terminated with everything in it.

## The console

`SshConsole` reports redirected input and output instead of failing: with redirected input `EnterRawMode` returns false. `Size`
is that of standard output, else (not on Windows) of standard input, and null when neither is a terminal. Raw mode
turns off echo, line editing, signal keys and output processing (`cfmakeraw`; on Windows virtual-terminal input and output and the
UTF-8 code page). It is restored on dispose, on cancellation of the token given to it, when the process exits or an exception goes
unhandled, and on SIGINT, SIGQUIT, SIGTERM and SIGHUP or the Windows console events, which then take their usual effect. A signal
the process was started to ignore (`nohup`, a background job) is left alone and the terminal stays raw. A forced kill cannot be
covered. After a stop and continue, raw mode is applied again. Size changes come from `SIGWINCH`; Windows is polled.
Once the console is disposed its streams throw `ObjectDisposedException`, so that nothing goes to a file or socket that has
taken the descriptor's number since. A write already under way finishes first.
Do not mix it with `Console`'s input functions.
