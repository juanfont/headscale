# Replay Go tests with Rewind

[Rewind](https://rewindvm.dev/) needs x86_64 Linux and read/write access to
`/dev/kvm`. In `nix develop`, replace `go test` with `rewind test`.

```sh
rewind doctor
rewind test unit
rewind test server
rewind test --schedules 3 -run '^TestConnectDisconnectRace$' ./hscontrol/servertest
```

Go builds on the host. Each package runs in its own VM. Use `--schedules N`
for N extra schedules or `--debug` to keep successful recordings. Docker,
PostgreSQL and race tests run in native CI.

## Replay a failure

```sh
rewind debug rewind-failures/*/failure.rwd
rewind debug --pr 1234
rewind log RUN_ID --steps
```

Check `replay.json` for an exact match. Replay needs a compatible CPU from
the same vendor. PR downloads need authenticated `gh` and expire after seven
days. Recordings include guest files and test data. Review before sharing.
