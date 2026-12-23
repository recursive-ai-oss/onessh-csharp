# Speed

OneSsh and SSH.NET against the same OpenSSH `sshd` on loopback, held to the same algorithms (checked in the server's log), with
the same keys and sizes. Both libraries are used through their public API only.

```
tools/peers/openssh.sh /some/prefix
export ONESSH_OPENSSH=/some/prefix
dotnet run -c Release --project bench/OneSsh.Benchmarks -- --filter '*ConnectBenchmarks*'
```

Groups: `ConnectBenchmarks`, `ExecBenchmarks`, `BulkBenchmarks`, `ForwardBenchmarks`, `ScpBenchmarks`, `ServerBenchmarks`.
A filter can name one method, for example `'*BulkBenchmarks.Upload*'`; each group, or each method of `BulkBenchmarks`, finishes
in twenty minutes or less. The table, with versions, processor and load, is written to `bench-results/` (set
`ONESSH_BENCH_OUTPUT` to choose another directory). `bench/run.sh OUTPUT_DIRECTORY` runs every group in turn.
`ONESSH_BENCH_ITERATIONS=7` gives shorter, indicative runs, and `ONESSH_BENCH_CASE=TEXT` keeps only the cases whose name contains the
text. `ONESSH_BENCH_QUICK=1` runs every case once, to check that it works; its
numbers mean nothing.

- **Ratios** below 1 mean OneSsh took less time, or allocated less, than the comparator. `±` is the 95 % confidence interval of
  the mean.
- **A row exists only where both libraries have the algorithm.** The table lists what only one of them has.
- **Allocated** counts managed allocation in the whole benchmarking process, including the echo server of the forwarding rows,
  which is the same for both.
- **OpenSSH rows are information.** `ssh` runs as a process, so its times include starting it, and its connect row runs an
  empty command.
- **Server rows are information**, there being no managed server to compare with: `ssh` against our server, which answers from
  memory, and against `sshd`, which starts a shell.
- Numbers count only from a quiet machine with nothing else running on it.
