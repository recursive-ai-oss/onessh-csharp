# Copying files with SCP

`SshConnection.UploadAsync` and `DownloadAsync`, and the one-line `Ssh.UploadAsync` and `Ssh.DownloadAsync`, speak the classic scp
protocol, as `scp -O` does. The server needs an `scp` program. For SFTP use a subsystem library.

## The protocol

It has no specification; this is what OpenSSH 10.6 was observed to do. The client runs `scp [-r] [-p] -t -- path` to upload and
`-f` to download. The side with the files sends lines, the other answers each, and the data of each file, with a status byte: 0, or
1 or 2 followed by a line of error text.

| Line | Meaning |
|---|---|
| `Cmmmm size name` | A file: octal mode, then `size` bytes and a status from the sender |
| `Dmmmm 0 name` | A directory; its entries follow |
| `E` | End of the directory |
| `Tmtime 0 atime 0` | Times in seconds of what follows (with `-p`) |

Also observed: a download of `dir/` or `dir//` sends the name `dir`; `.` and `dir/.` send the name `.`; an unreadable file
produces an error line and the sender goes on with the rest; a receiver that answers a `C` or `D` line with an error expects no
data for it; without `-p` an `scp` receiver keeps the mode of an existing file and drops set-user-ID bits from new ones.

## Paths

- A remote path is put in single quotes, so a POSIX shell takes every character of it literally: no `~`, variables or wildcards.
  A relative path starts at the remote home, so write `notes.txt`, not `~/notes.txt`.
- **A server whose shell is not POSIX is not supported by this quoting.** `cmd.exe`, the default of OpenSSH on Windows, gives single
  quotes no meaning: paths arrive with the quotes and fail, and characters such as `&` in a path can be run as commands. PowerShell
  treats a quote inside a path differently. Do not pass untrusted paths to such a server. Network devices with their own command
  lines may likewise take the quotes literally.
- A download's remote path must end in a real name, not `.` or `..`, so that what the server sends can be checked against it.
- A destination that is an existing directory receives the entry inside it; otherwise the destination is the new entry. A stream
  upload names the file after the last part of the remote path.
- A directory is copied only with `ScpOptions.Recursive` (`recursive: true` on the one-line calls).

## Downloads do not trust the server

- Names that are empty, `.`, `..`, hold `/`, `\` or a control character, start with a drive letter, or are not UTF-8 are refused
  on every system. On Windows, device names, names ending in a dot or space and the characters `<>:"|?*` are refused too.
- The first name must be the one asked for, and only one thing is accepted: no second file, and no directory unless recursion is
  on (CVE-2019-6111, CVE-2018-20685).
- Text from the server in an error message, and the remote `scp`'s standard error, has control characters, Unicode format
  characters (those that reorder or hide text) and line separators replaced with `?` (CVE-2019-6109, CVE-2019-6110). A file
  name that is accepted keeps its format characters, which are legal in names: escape `ScpProgress.Path` before showing it.
- A symbolic link below the destination, in the place of anything to be written, fails the transfer. The destination directory
  you name may itself be a link. This does not guard against another local process swapping directories for links during the
  transfer.
- `MaxBytes` (64 GiB), `MaxEntries` (100,000), `MaxDepth` (64) and a line length of 8 KiB bound what a server can send.
  Set-user-ID, set-group-ID and sticky bits are never taken from the server, and a replaced file does not keep the ones it had.
  (A directory made inside a set-group-ID directory still inherits that bit from the local system unless `Preserve` sets the mode.)

## What a failure leaves

The first error ends a transfer (`scp` would go on with other files). Success means the protocol completed and the remote `scp`
did not report failure.

**Download.** Each file is written beside its destination as `.onessh-….part` and renamed when whole, so a file is never seen
half-written. A new file or tree gets its name only after the whole transfer succeeded; on failure or cancellation it is removed.
When copying into a tree that already exists, files finished before the failure stay. A forced process kill can leave `.part`
entries. A replaced file is a new file: its owner becomes the current user and hard links to it keep the old contents. A stream
destination has received part of the data when the call throws.

**Upload.** The remote `scp` writes in place, and the protocol offers no way to take that back. After a failure or cancellation
the file in transit is **left cut short**, and **a file that was being overwritten may keep its old length, holding new data
followed by old**, so its size does not show the failure (observed with OpenSSH 10.6). Files and directories already copied stay.
Where that matters, upload to a new name and rename it on the server after the call returns.

## Uploads

Symbolic links are followed; a link to a directory that contains it fails the transfer. Anything that reports a length of zero,
including a named pipe or device, is sent as an empty file without being opened. A file that shrinks while being read fails the
transfer. On Windows files are sent with mode 0644 and directories 0755.
