# sysDNS

[`sysdns/`](sysdns/) is a from-scratch DNS resolver in C.

It encodes queries, sends them over UDP, parses answers (including compressed
names), retries on timeout, caches records for their TTL inside one process,
and can walk from a root server with `--recursive`.

**Security hardened**: The codebase is built with -Wall -Wextra, tested under
AddressSanitizer/UBSan, and includes parser fuzzing. All packet parsing uses
bounds-checked reads with no unsafe string functions.

```sh
cd sysdns
make test          # Run 358 unit tests
make sanitize      # Run with ASan/UBSan
make fuzz          # Fuzz the parser (40k+ iterations)
./sysdns example.com A --server 1.1.1.1
```

See [sysdns/README.md](sysdns/README.md) for the protocol notes and the build.
