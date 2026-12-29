# Cross-component tests

## The CIFAR test's blob cache

`e2e/test_package_execution_e2e.py::test_cifar10_example_trains_end_to_end` is opt-in
(`UDCS_CIFAR_ENV`, `UDCS_CIFAR_DATA`). Its PyTorch environment is about 4 GB, so it keeps
the blobs of a run in `%USERPROFILE%\udcs-test-cache\blobs` and reuses them in the next.

**Reused.** Blob files only, each named by its SHA-256. They are copied into the new
controller's store, owned by `itadmin` alone, and into the node's cache. No database,
credential, key or job state is kept. Every blob of the run is kept, including the example's
source and the job's outputs.

**Not exercised on a seeded run.** Uploading the environment and dataset, and the node
downloading them. Hashing on the client, registration, approval, scheduling, staging (which
re-hashes every file), execution and result upload still happen. A change to a transfer
path needs a fresh run.

**Fresh run.** Set `UDCS_TEST_CACHE=off`, which neither loads nor saves. To rebuild the cache,
delete its directory. `UDCS_TEST_CACHE=<directory>` moves it.

**Filling it.** A passing run saves by itself. To take the blobs of another run, give the
test's temporary directory (the one holding `blobs/` and `node/`), once that run has ended:

```powershell
uv run python tests/e2e/seed_cache.py save <run-dir>
```

**Safety and limits.**

- A file is used only if its bytes hash to its name; an entry that does not is deleted.
  Links and junctions are ignored.
- The cache is skipped, with a warning, if it or a subdirectory is owned or writable by an
  account other than yours, `SYSTEM` or `Administrators`. Its parent directories and each
  file's own ACL are not checked, and no ACL is changed.
- Nothing is ever pruned. Old blobs take disk space and count against the administrator's
  50 GiB storage quota in the test; delete the directory when it grows.
- A seeded run holds three copies of the blobs (cache, controller, node) before staging.
