# Legacy compatibility fixtures

Both MBX1 files were produced with the writer at commit `a131540` before
the VFS changed. They contain synthetic data and public test credentials.

| File | Test credential |
| --- | --- |
| `pass.mbx1` | `fixture password` with Argon2id costs 8192 KiB, one iteration and one lane |
| `raw.mbx1` | 43 uppercase `A` characters, representing 32 zero bytes |

Each tree has a `docs` directory, `docs/legacy.txt` containing
`legacy fixture` followed by a newline, the file attribute `user.demo`
with value `hello` and a root symlink `link` to `docs/legacy.txt`.

Keep these fixed to detect changes to the old postcard schema. For a
manual test, copy a fixture into a disposable profile. Unlock replaces
the working copy with an MBX2 directory and retains the original as a backup.
