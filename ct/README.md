# BitsParser for Cyber Triage

This fork builds the BitsParser executables, for Windows and Linux, that Cyber
Triage runs to parse the BITS job database (`qmgr.db`, and
`qmgr0.dat`/`qmgr1.dat` on older Windows).

Work happens on `master`. Upstream is
[fireeye/BitsParser](https://github.com/fireeye/BitsParser), unchanged since
2021.

## What differs from upstream

- **Valid JSON output.** Upstream prints each job as its own JSON object; the
  fork writes one document, `{"jobs": [...]}`.
- **Newer ESE databases.** From ESE format 0x620 revision 0x122 (Windows 11
  24H2, Server 2025), the upper 4 bits of a page header's tag count are reserved,
  and `ese/ese.py` masks them. It also handles tables with no long-value tree.
- **`qmgr0.dat` from Windows 8.1 on.** These files, which Windows used until
  Windows 10 version 1709 replaced them with `qmgr.db`, have 8 more bytes in
  front of the signature. Upstream does not recognize them.
- **XP and Server 2003 job delimiters.** `requirements.txt` pins
  [ANSSI-FR/bits_parser](https://github.com/ANSSI-FR/bits_parser) to a commit
  that has the Server 2003 (NT 5.2) job delimiter the PyPI release lacks.
  `BitsParser.py` adds the XP (NT 5.1) one. Without it, XP jobs have no ID.
- **`\\?\C:\` paths.** The library drops a file, and its URL, when its
  destination path starts with `\\?\`. `BitsParser.py` corrects that.
- **A whole directory in one run.** Upstream writes the output once per file,
  so with `-o` only the last file's jobs were left. The fork writes the jobs of
  all files once, and the last entry of a job is its newest. The logs are read from
  the oldest to the newest. The time a job was last saved tells whether these or the
  database are newer. Without one, the order is: what the database has left of deleted
  or changed jobs, the logs, and the jobs that are active in the database. What the
  database has left of a job that is active in it is always older than that, even with
  a later time.
  `SourceFile` names the file an entry was found in.
- **`Files` once per job.** An older entry of a job has no `Files` when they are
  the same as those of the job's last entry. In a busy queue the output is much
  smaller that way.
- **Jobs matched with files.** With `--carveall`, a job gets its files even when
  they are in another log, and so does every copy of a job, not only the first.
  In the logs this includes files with a long address, which are stored apart from
  their row, and jobs whose record goes over several blocks. What the database has
  left of such a file is only given to a job when it can't be another one's. If not,
  it is an entry of its own. A file has the address that Windows itself reports, which
  is the final one after a redirect. `OtherURLs` lists the others that were found for it.
- **Several files per job in `qmgr0.dat`.** The library looks for the start of
  each file in a way that skips files with some sizes, and any that goes to a
  server's share. `BitsParser.py` reads them one after the other, and goes on behind
  one that is damaged.
- **Uploads and jobs with errors in `qmgr.db`.** Upstream takes every job for a
  download, misses the files of an upload, and gives a job that has an error no
  times or wrong ones, as the records are not quite like those of `qmgr0.dat`.
- **`ModifiedTime` in `qmgr.db`.** It is the time that Windows itself reports as the
  job's last change. Upstream gives the time the job was last saved.
- **Values as they are.** A `%NAME%` in a path stays, where upstream fills in the
  variable of the machine running BitsParser. A text that has a control character
  keeps its accented and non-Latin letters. A path that has a character without a
  shape of its own, such as one that turns the text around it, is kept with it. A
  size that Windows doesn't know, which it stores as -1, is left out. The state is
  `acknowledged`, without the library's typo.
- **Damaged databases.** With carving, the jobs that can still be found are written
  when the database's own index can't be read. Pages that lead back to themselves no
  longer keep BitsParser running forever, and one time that is impossible no longer
  costs the rest of the record. A record with a type, priority or state that there
  isn't is not a job.
- **Faster.** Searches in the library that went byte by byte are replaced.
  Reading a directory takes 1 to 3 seconds instead of 15 to 30.
- **`--no-sid-lookup`.** Writes only `OwnerSID`, without resolving it against
  the accounts of the machine running BitsParser. Cyber Triage passes it. The
  lookup only works on Windows. On Linux, without this option, each SID prints
  a warning to stderr.
- **Failure exit code.** Exits 1 when a file named by `-i`, or a database in a
  directory, is not a recognized BITS database or cannot be parsed. With
  `--carveall`, a file named by `-i` that isn't a database, such as a log, is only
  carved, and that is no failure unless it has a database's name. The jobs that
  were found anyway, by carving or in other files, are still written. Without any,
  there is no output file. Cyber Triage reports that exit code as a host analysis
  issue.
- **Pinned build.** `requirements-build.txt` pins PyInstaller and its
  dependencies, and `.github/workflows/ct_release.yml` builds the executables.

## Getting the executables

Do not build locally. Download a release from this repository's Releases page.
Each release has:

| File | Contents |
|---|---|
| `BitsParser-<tag>-windows-x64.zip` | `BitsParser.exe`, a PyInstaller one-file build |
| `BitsParser-<tag>-linux-x86_64.tar.gz` | `BitsParser`, a PyInstaller one-file build |
| `SHA256SUMS` | SHA-256 of both archives |

Both archives also carry `LICENSE`, `Apache-1.1-Impacket.txt`, both
requirements files and a `SOURCE.txt` naming the exact source commit and build.

The Windows exe bundles Python 3.11 and its C runtime, so it needs nothing
installed.

The Linux exe bundles Python 3.11 and everything else except glibc. It is built
on AlmaLinux 8, so it runs on x86-64 Linux with glibc 2.28 or later: RHEL 8 and
its rebuilds, and every newer distro. glibc 2.28 is the oldest of any Linux
still in support. It does not run on distros that use musl instead of glibc,
such as Alpine. The smoke test fails the build if anything in it needs a newer
glibc.

Every push to `master` builds the same archives and keeps them as workflow
artifacts for the run. Only a tag publishes a release.

## Making a release

1. Make sure the `ct_release` workflow passes on `master`.
2. Tag the commit `ct-<yyyymmdd>.<n>`, for example `ct-20261002.1`.
3. Push the tag. The workflow publishes the release.

Never move or reuse a tag. Cyber Triage pins a release by its SHA-256.

The smoke test in the workflow makes its own small `qmgr0.dat` files and logs. Before
pinning a new release in Cyber Triage, run its `BITSDbParserTest`, which parses
databases from real Windows hosts.

## Updating a dependency

Change its pin in `requirements.txt` or `requirements-build.txt` in its own
commit, then release.

## Licence

Apache-2.0, the same as upstream. `ese/` comes from Impacket, under the Apache
Software License 1.1 in `Apache-1.1-Impacket.txt`. The source for every release
is this repository at the commit named in its `SOURCE.txt`.
