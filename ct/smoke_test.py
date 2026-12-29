#!/usr/bin/env python3
"""Smoke test for the Cyber Triage build of BitsParser.

Usage: smoke_test.py <BitsParser.exe or BitsParser>

Run it with the Python that has PyInstaller installed, on the platform the exe
was built for.

Makes the qmgr0.dat files and the transaction logs it needs. The real-data check is BITSDbParserTest in
Cyber Triage, which runs the release on databases from real Windows hosts.
"""

import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import uuid

from PyInstaller.archive.readers import PKG_ITEM_BINARY, CArchiveReader

# Bundled by PyInstaller, so the exe needs nothing installed on the machine.
if sys.platform == "win32":
    BUNDLED = ("python311.dll", "vcruntime140.dll", "ucrtbase.dll")
else:
    # Everything but glibc, which every mainstream Linux has.
    BUNDLED = ("libpython3.11.so",)

# The Linux exe must run on glibc 2.28 (RHEL 8), the oldest of any Linux still in support.
OLDEST_GLIBC = (2, 28)

# Markers in a qmgr0.dat file
QMGR_SIGNATURE = bytes.fromhex("13F72BC84099124A9F1A3AAEBD894EEA")
QUEUE_MARKER = bytes.fromhex("47445F00A9BDBA449851C47BB6C07ACE")
TRANSFER_MARKER = bytes.fromhex("36DA56776F515A43ACAC44A248FFF34D")

JOB_ID = "0f0e0d0c-0b0a-0908-0706-050403020100"
SOURCE_URL = "http://example.com/a.bin"

# One database per layout: name, bytes in front of the signature, job delimiter, destination path
OLD_DATABASES = (
    ("Windows XP", 16, "DD63784CCDD8F74A82EF8553C0B640C4", "C:\\Temp\\a.bin"),
    ("Windows 7", 16, "8C93EA64030F6840B46FF97FE51D4DCD", "C:\\Temp\\a.bin"),
    ("Windows 8.1", 24, "8C93EA64030F6840B46FF97FE51D4DCD", "C:\\Temp\\a.bin"),
    ("Windows 10 1511", 24, "B346ED3D3B10F944BC2FE8378BD31986", "\\\\?\\C:\\Temp\\a.bin"),
)

# What a job record and a file record start with in qmgr.db and its transaction logs
JOB_RECORD = bytes.fromhex("A15609E143AFC94292E66F9856EBA7F6")
UPLOAD_RECORD = bytes.fromhex("D057568F2C013E4EAD2CF4A5D7656FAF")  # in front of JOB_RECORD
FILE_RECORD = bytes.fromhex("E4CF9E5146D99743B73E268513051AB2")
# A row has its GUID, one of these, and its record or the number of the record, which is stored apart when it is long
ROW_WITH_RECORD = bytes.fromhex("FE0001040001")
ROW_WITH_NUMBER = bytes.fromhex("FE0001040005")
RECORD_PART_SIZE = 4050
# A very long record is written to the logs in steps of this size
RECORD_STEP_SIZE = 16384
ESE_SIGNATURE = bytes.fromhex("EFCDAB89")

# Times as Windows stores them, in 100-nanosecond steps
CREATED = 131000000000000000  # 2016-02-15T08:53:20Z
MINUTE = 600000000
DAY = 1440 * MINUTE


def run(arguments):
    """Runs a command and returns its exit code and combined output."""
    result = subprocess.run(
        arguments, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=300
    )
    return result.returncode, result.stdout.decode("utf-8", "replace")


def text(value):
    """Returns a string the way BITS stores it: its length, then UTF-16 with a terminating null."""
    return struct.pack("<I", len(value) + 1) + (value + "\0").encode("utf-16-le")


def file_entry(destination, source=SOURCE_URL, downloaded=5, size=10, temporary="C:\\Temp\\BIT1.tmp"):
    """Returns what BITS stores about a file."""
    return (
        text(destination) + text(source) + text(temporary)
        + struct.pack("<QQB", downloaded, size, 1)
        + text("C:\\") + text("\\\\?\\Volume{00000000-0000-0000-0000-000000000000}\\")
        + bytes(37)
    )


def job_entry(
    job_id, state, files, job_type=0, name="Smoke test", description="", command="", arguments="", errors=(),
    changed=CREATED, saved=CREATED + 10 * MINUTE, expires=CREATED,
):
    """Returns what BITS stores about a job. files are the files themselves, or their GUIDs since qmgr.db."""
    return (
        struct.pack("<IIII", 0, 2, state, job_type)  # normal priority
        + uuid.UUID(job_id).bytes_le
        + text(name) + text(description) + text(command) + text(arguments)
        + text("S-1-5-18")
        + bytes(8)
        + TRANSFER_MARKER
        + struct.pack("<I", len(files)) + b"".join(files)
        + TRANSFER_MARKER
        + struct.pack("<I", len(errors)) + b"".join(errors)
        + struct.pack("<III", 0, 600, 1209600)
        + struct.pack("<QQQ", CREATED, saved, changed) + bytes(14) + struct.pack("<QQ", CREATED, expires)
    )


def file_row(file_id, entry):
    """Returns the row of a file in qmgr.db or its logs."""
    return file_id + ROW_WITH_RECORD + FILE_RECORD + entry


def separate_record(number, record):
    """Returns a record that is stored apart from its row, cut into parts that have its number and their offset in front."""
    parts = b""
    for step_end in range(RECORD_STEP_SIZE, len(record) + RECORD_STEP_SIZE, RECORD_STEP_SIZE):
        step = record[:step_end]
        start = step_end - RECORD_STEP_SIZE
        if start % RECORD_PART_SIZE:
            # Each step first writes the last part of the one before again, with what it adds to this
            old_size = start % RECORD_PART_SIZE
            part = step[start - old_size:][:RECORD_PART_SIZE]
            parts += bytes(100) + struct.pack("<HHH", len(part), old_size, len(part)) + part
            start += RECORD_PART_SIZE - old_size
        for offset in range(start, len(step), RECORD_PART_SIZE):
            part = step[offset:offset + RECORD_PART_SIZE]
            parts += bytes(40) + struct.pack("<HHH", 12, 0, len(part)) + struct.pack(">QI", number, offset) + part
    return parts


def database(*pages):
    """Returns a qmgr.db file without a usable index. Each page is given as the keys and the data of its values. Only a part of a separate record has a key."""
    content = bytes(4) + ESE_SIGNATURE + bytes(16384 - 8)
    for values in pages:
        body, tags = b"", b""
        for key, data in values:
            value = (struct.pack("<H", len(key)) + key if key else b"") + data
            tags = struct.pack("<HH", len(value), len(body)) + tags
            body += value
        content += (bytes(80) + body).ljust(16384 - len(tags), b"\0") + tags
    return content


def log_file(*records):
    """Returns a transaction log with these records, some space apart."""
    return bytes(4096) + b"".join(record + bytes(512) for record in records)


def log_blocks(first, generation, data):
    """Returns the blocks of a transaction log with this data, from block number first on. All but the first go on with the block before."""
    blocks = b""
    while data:
        header = bytes(10) + struct.pack("<HI", first + len(blocks) // 4096, generation) + bytes(24)
        header += b"\x4d\0\0" if blocks else b""
        blocks += (header + data[:4096 - len(header)]).ljust(4096, b"\0")
        data = data[4096 - len(header):]
    return blocks


def old_database(signature_offset, job_delimiter, *jobs):
    """Returns a qmgr0.dat file, the format before qmgr.db, that holds these jobs."""
    delimiter = bytes.fromhex(job_delimiter)
    return (
        bytes(signature_offset)
        + QMGR_SIGNATURE
        + QUEUE_MARKER + struct.pack("<I", len(jobs)) + delimiter + b"".join(job + delimiter for job in jobs) + QUEUE_MARKER
        + QMGR_SIGNATURE
        + bytes(4096)
    )


def parse_directory(exe, directory, name, contents):
    """Runs BitsParser on a directory with these files. Returns the exit code, the jobs and the messages."""
    queue = os.path.join(directory, name)
    out = os.path.join(directory, f"{name}.json")
    os.mkdir(queue)
    for file_name, content in contents.items():
        with open(os.path.join(queue, file_name), "wb") as file_object:
            file_object.write(content)

    # The arguments Cyber Triage passes, in BitsParserCommand.
    exit_code, output = run([exe, "-i", queue, "-o", out, "--carveall", "--no-sid-lookup"])
    jobs = []
    if os.path.isfile(out):
        with open(out, encoding="utf-8") as file_object:
            jobs = json.load(file_object)["jobs"]
    return exit_code, jobs, output


def fields(items, *names):
    """Returns these fields of each item."""
    return [tuple(item.get(name) for name in names) for item in items]


def check_cases(exe, directory, cases):
    """Parses a directory for each case, which is its name, its files, and the exit code and jobs to expect. Returns what is wrong with the results."""
    failures = []
    for name, contents, expected_code, expected in cases:
        exit_code, jobs, output = parse_directory(exe, directory, name, contents)
        found = [
            (job.get("JobId"), job.get("JobState"), fields(job.get("Files", []), "DestFile", "SourceURL"), job.get("SourceFile"))
            for job in jobs
        ]
        print(f"{name}: exit code {exit_code}, jobs {found}")
        if exit_code != expected_code or found != expected:
            failures.append(f"{name} gave exit code {exit_code} and {found}: {output}")
    return failures


def check_old_databases(exe, directory):
    """Parses one database per old layout and returns what is wrong with the results."""
    failures = []
    for name, signature_offset, job_delimiter, destination in OLD_DATABASES:
        database = os.path.join(directory, "qmgr0.dat")
        out = os.path.join(directory, f"{name}.json")
        with open(database, "wb") as file_object:
            file_object.write(old_database(signature_offset, job_delimiter, job_entry(JOB_ID, 0, [file_entry(destination)])))

        exit_code, output = run([exe, "-i", database, "-o", out, "--carvedb", "--no-sid-lookup"])
        found = []
        if os.path.isfile(out):
            with open(out, encoding="utf-8") as file_object:
                found = [
                    (job.get("JobId"), file.get("DestFile"), file.get("SourceURL"))
                    for job in json.load(file_object)["jobs"]
                    for file in job.get("Files", [{}])
                ]
        print(f"{name} database: exit code {exit_code}, jobs {found}")
        if exit_code != 0 or found != [(JOB_ID, destination, SOURCE_URL)]:
            failures.append(f"the {name} database gave exit code {exit_code} and {found}: {output}")
    return failures


def check_directory(exe, directory):
    """Parses directories with transaction logs and databases, for which entry of a job is its newest. Returns what is wrong with the results."""
    file_id = uuid.UUID("00000001-0000-0000-0000-000000000000").bytes_le
    other_job_id = JOB_ID.replace("0f0e", "1f1e")
    destination = "C:\\Temp\\a.bin"

    # The file is only in the oldest log. The job was queued when that was written, and is transferred in the newest.
    logs = {
        "edb.log": log_file(JOB_RECORD + job_entry(JOB_ID, 6, [file_id])),
        "edb00001.log": log_file(JOB_RECORD + job_entry(other_job_id, 0, [file_id])),
        "edbtmp.log": log_file(file_row(file_id, file_entry(destination)), JOB_RECORD + job_entry(JOB_ID, 0, [file_id])),
    }

    def remnant(saved):
        return database([(None, JOB_RECORD + job_entry(JOB_ID, 3, [file_id], saved=saved))])

    # An older entry with the same files as the newest one comes without them
    files = [(destination, SOURCE_URL)]
    logs_expected = [
        (JOB_ID, "queued", [], "edbtmp.log"),
        (other_job_id, "queued", files, "edb00001.log"),
        (JOB_ID, "transferred", files, "edb.log"),
    ]

    def old(state, file, saved=CREATED):
        return old_database(16, OLD_DATABASES[1][2], job_entry(JOB_ID, state, [file_entry(file)], saved=saved))

    delimiter = bytes.fromhex(OLD_DATABASES[1][2])
    # The library only finds the ID of such a job when none of its texts is empty, and when the ID, like Windows' own, doesn't look like a time
    old_job_id = JOB_ID.replace("-0908-", "-4908-")
    old_active, old_remnant, old_late_remnant = (
        job_entry(old_job_id, state, [file_entry(destination)], description="d", command="c", arguments="a", saved=saved)
        for state, saved in ((6, CREATED + MINUTE), (0, CREATED), (0, CREATED + DAY))
    )

    def with_remnant(entry):
        return old_database(16, OLD_DATABASES[1][2], old_active) + delimiter + entry + delimiter

    def with_remnant_expected(name):
        return [(old_job_id, "queued", [], name), (old_job_id, "transferred", files, name)]

    # Without the end of the record there are no times, so only the order of the logs tells which entry is the newest
    queued, suspended = (JOB_RECORD + job_entry(JOB_ID, state, [file_id], description="Without its end").split(TRANSFER_MARKER)[0] + TRANSFER_MARKER for state in (0, 3))
    cases = (
        ("logs", logs, 0, logs_expected),
        # The jobs in the logs are not lost when the database is unreadable, and the exit code still reports it
        ("logs and a damaged database", {**logs, "qmgr.db": bytes(65536)}, 1, logs_expected),
        # What such a database has left of a job is still found, and is older than what the logs have
        ("logs and a database without an index", {**logs, "qmgr.db": remnant(CREATED)}, 1, [(JOB_ID, "suspended", [], "qmgr.db")] + logs_expected),
        ("a log and a database with another name", {"edb00001.log": logs["edb.log"], "host_qmgr.db": remnant(CREATED)}, 1,
         [(JOB_ID, "suspended", [], "host_qmgr.db"), (JOB_ID, "transferred", [], "edb00001.log")]),
        # A time that is still to come is not one that the job was saved at
        ("logs and a database with a damaged time", {**logs, "qmgr.db": remnant(CREATED + 25000 * DAY)}, 1, [(JOB_ID, "suspended", [], "qmgr.db")] + logs_expected),
        ("logs from before and after the clock was set back", {
            "edb00001.log": log_file(file_row(file_id, file_entry(destination)), JOB_RECORD + job_entry(JOB_ID, 0, [file_id], saved=CREATED + DAY)),
            "edb.log": log_file(JOB_RECORD + job_entry(JOB_ID, 6, [file_id], saved=CREATED)),
        }, 0, [(JOB_ID, "queued", [], "edb00001.log"), (JOB_ID, "transferred", files, "edb.log")]),
        ("logs without times", {"edb00001.log": log_file(queued), "edb00002.log": log_file(suspended), "edb.log": log_file(queued)}, 0,
         [(JOB_ID, "suspended", [], "edb00002.log"), (JOB_ID, "queued", [], "edb.log")]),
        ("old databases", {"qmgr0.dat": old(0, destination), "qmgr1.dat": old(6, "C:\\Temp\\b.bin")}, 0,
         [(JOB_ID, "queued", files, "qmgr0.dat"), (JOB_ID, "transferred", [("C:\\Temp\\b.bin", SOURCE_URL)], "qmgr1.dat")]),
        # Windows writes them in turn
        ("old databases with the first one newer", {"qmgr0.dat": old(6, destination, CREATED + MINUTE), "qmgr1.dat": old(0, destination)}, 0,
         [(JOB_ID, "queued", [], "qmgr1.dat"), (JOB_ID, "transferred", files, "qmgr0.dat")]),
        ("old database with what is left of an older entry", {"qmgr0.dat": with_remnant(old_remnant)}, 0, with_remnant_expected("qmgr0.dat")),
        ("old database from before and after the clock was set back", {"qmgr0.dat": with_remnant(old_late_remnant)}, 0, with_remnant_expected("qmgr0.dat")),
        ("old database with another name", {"host_qmgr0.dat": with_remnant(old_remnant)}, 0, with_remnant_expected("host_qmgr0.dat")),
        # The first log has the entry that is in the database too. The newest one, of which only the start is there, has no time.
        ("logs that go on after an active entry of the database", {
            "qmgr0.dat": old(0, destination), "qmgr.db": database(),
            "edb00001.log": log_file(JOB_RECORD + job_entry(JOB_ID, 0, [file_id], saved=CREATED)), "edb.log": log_file(suspended),
        }, 1, [(JOB_ID, "queued", [], "edb00001.log"), (JOB_ID, "queued", files, "qmgr0.dat"), (JOB_ID, "suspended", [], "edb.log")]),
        # The database has the same entry twice, and only the first one was saved after the one in the log
        ("log and a database that was saved before and after it", {
            "qmgr.db": database(*([(None, JOB_RECORD + job_entry(JOB_ID, 0, [file_id], saved=saved))] for saved in (CREATED + DAY, CREATED))),
            "edb.log": log_file(JOB_RECORD + job_entry(JOB_ID, 3, [file_id])),
        }, 1, [(JOB_ID, "suspended", [], "edb.log"), (JOB_ID, "queued", [], "qmgr.db")]),
        # The list of files is overwritten in the newest entry
        ("logs with an entry that ends in front of its files", {
            "edb00001.log": log_file(file_row(file_id, file_entry(destination)), JOB_RECORD + job_entry(JOB_ID, 0, [file_id])),
            "edb.log": log_file(suspended + JOB_RECORD + job_entry(other_job_id, 0, [file_id])),
        }, 0, [(JOB_ID, "queued", [], "edb00001.log"), (JOB_ID, "suspended", files, "edb.log"), (other_job_id, "queued", files, "edb.log")]),
    )
    return check_cases(exe, directory, cases)


def check_matching(exe, directory):
    """Parses directories in which it isn't plain whose a file is. Returns what is wrong with the results."""
    other_job_id = JOB_ID.replace("0f0e", "1f1e")
    file_a, file_b, unknown_file = (uuid.UUID(f"0000000{number}-0000-0000-0000-000000000000").bytes_le for number in (1, 2, 3))
    destination, other_destination = "C:\\Temp\\a.bin", "C:\\Temp\\b.bin"
    job_a, job_b = JOB_RECORD + job_entry(JOB_ID, 3, [file_a]), JOB_RECORD + job_entry(other_job_id, 6, [file_b])
    only_a = [(destination, SOURCE_URL)]
    record = FILE_RECORD + file_entry(destination)

    def number_row(guid, number):
        return None, guid + ROW_WITH_NUMBER + struct.pack("<Q", number) + bytes(40)

    # A record that was cut off behind its files, one of which is not there anymore. The files of another job follow.
    cut_job = JOB_RECORD + job_entry(JOB_ID, 0, []).split(TRANSFER_MARKER)[0] + TRANSFER_MARKER + struct.pack("<I", 2) + file_a + unknown_file
    # A record's key is its number and the part's offset. The number has 4 bytes in a database that an older Windows made.
    key, old_key = struct.pack(">QI", 1, 0), struct.pack(">II", 1, 0)
    # A very long list of files, of which the first, the last, and one that is in the part that is written twice are there
    # Their GUIDs consist of digits, which must not be read as a part of the pattern that the next step is searched with
    many_files = [b"%016d" % number for number in range(1500)]
    long_job = job_entry(JOB_ID, 0, many_files)
    listed = [f"C:\\Temp\\{number}.bin" for number in (0, 1000, 1499)]
    rows = [file_row(many_files[number], file_entry(path)) for number, path in zip((0, 1000, 1499), listed)]
    all_listed = [(path, SOURCE_URL) for path in listed]
    # A change of its state is written without the number, and here only the first part of the list is in one piece. What follows is not part of it.
    changed_job = JOB_RECORD + job_entry(JOB_ID, 6, many_files)
    list_start = changed_job.index(TRANSFER_MARKER) + 20
    changed_job = changed_job[:RECORD_PART_SIZE] + bytes((list_start - RECORD_PART_SIZE) % 16) + file_b

    return check_cases(exe, directory, (
        ("job that is cut off in front of another", {"edb.log": log_file(
            file_row(file_a, file_entry(destination)),
            cut_job + file_row(file_b, file_entry(other_destination)) + job_b,
        )}, 0, [(JOB_ID, "queued", only_a, "edb.log"), (other_job_id, "transferred", [(other_destination, SOURCE_URL)], "edb.log")]),
        ("job with a very long list of files", {"edb.log": log_file(
            *rows, file_row(file_b, file_entry(other_destination)), separate_record(5, JOB_RECORD + long_job), changed_job,
        )}, 0, [
            (JOB_ID, "queued", [], "edb.log"),
            (None, None, [(other_destination, SOURCE_URL)], "edb.log"),
            (JOB_ID, "transferred", all_listed, "edb.log"),
        ]),
        # The rest of the first record is not there. The next one has the same number and files, but it is not the rest.
        ("very long list of files without its end", {"edb.log": log_file(
            *rows, separate_record(5, (JOB_RECORD + long_job)[:RECORD_STEP_SIZE]), separate_record(5, JOB_RECORD + job_entry(JOB_ID, 6, many_files)),
        )}, 0, [(JOB_ID, "queued", all_listed[:2], "edb.log"), (JOB_ID, "transferred", all_listed, "edb.log")]),
        # A changed file has no GUID. It is the same one if the temporary file is, wherever it was redirected to.
        ("changed files", {
            "qmgr.db": database([(None, file_row(file_a, file_entry(destination, "http://example.com/old")))]),
            "edb.log": log_file(separate_record(1, record), job_a),
        }, 1, [(JOB_ID, "suspended", only_a, "edb.log")]),
        ("changed files with another name of the database", {
            "host_qmgr.db": database([(None, file_row(file_a, file_entry(destination, "http://example.com/old")))]),
            "edb00001.log": log_file(separate_record(1, record)), "edb.log": log_file(job_a),
        }, 1, [(JOB_ID, "suspended", only_a, "edb.log")]),
        # With no temporary file yet, the address is needed as well
        ("changed files without a temporary file", {"edb.log": log_file(
            file_row(file_a, file_entry(destination, temporary="")),
            separate_record(1, FILE_RECORD + file_entry(destination, "http://example.com/other")),
            separate_record(2, record),
            job_a,
        )}, 0, [(None, None, [(destination, "http://example.com/other")], "edb.log"), (JOB_ID, "suspended", only_a, "edb.log")]),
        # The row of a job can have the number too, as each table has its own numbers
        ("database with a separate record", {"qmgr.db": database(
            [(key, record)], [number_row(file_a, 1), number_row(uuid.UUID(JOB_ID).bytes_le, 1)], [(None, job_a)],
        )}, 1, [(JOB_ID, "suspended", only_a, "qmgr.db")]),
        ("database with a separate record from an older Windows", {"qmgr.db": database([(old_key, record)], [number_row(file_a, 1)], [(None, job_a)])}, 1,
         [(JOB_ID, "suspended", only_a, "qmgr.db")]),
        ("database with a number that was used again", {"qmgr.db": database(
            [(key, record)], [number_row(file_a, 1), number_row(file_b, 1)], [(None, job_a), (None, job_b)],
        )}, 1, [(None, None, only_a, "qmgr.db"), (JOB_ID, "suspended", [], "qmgr.db"), (other_job_id, "transferred", [], "qmgr.db")]),
    ))


def check_records(exe, directory):
    """Parses a log with an upload, and with damaged jobs and ones that have an error. Returns what is wrong with the results."""
    job_ids = [JOB_ID.replace("0f0e", f"{number}f{number}e") for number in range(1, 7)]
    upload_file, download_file, damaged_file = (
        uuid.UUID(f"0000000{number}-0000-0000-0000-000000000000").bytes_le for number in (1, 2, 3)
    )
    # A path with a variable is a path like any other, and not to be filled in from the machine that runs this. A name can
    # have a character that turns the direction of the text around, so that it looks like another type of file.
    source, destination = "\\\\server\\share\\report.zip", "C:\\Temp\\%PATH%$HOME\\\u00fc\u202efdp.bin"
    # The error code has 4 bytes, and 8 in Windows 10 version 1709
    error = struct.pack("<IIIIIB", 0x80072EE7, 5, 0, 0, 0, 0)
    old_error = struct.pack("<QIIIIB", 0x80072EE7, 5, 0, 0, 0, 0)
    never = (1 << 64) - 1  # not a time that there can be
    contents = {"edb.log": log_file(
        # The file of an upload has a time in front
        upload_file + ROW_WITH_RECORD + FILE_RECORD + struct.pack("<Q", CREATED) + file_entry(source, size=never),
        file_row(download_file, file_entry(destination)),
        file_row(damaged_file, file_entry("overwritten", "overwritten")),
        # A name with a control character, and with what a longer one has left after its end
        UPLOAD_RECORD + JOB_RECORD + job_entry(JOB_ID, 5, [upload_file], 1, "Pr\u00fcfung\a\0\u7396", errors=[error], changed=CREATED + 2 * MINUTE),
        JOB_RECORD + job_entry(job_ids[0], 4, [download_file], errors=[error], changed=CREATED + 3 * MINUTE),
        # With two errors, these times also give a date when read with the wrong size
        JOB_RECORD + job_entry(job_ids[1], 4, [download_file], errors=[old_error, old_error], changed=CREATED + 4 * MINUTE),
        # The rest of a record with an impossible time is kept, and its errors still have the right size
        JOB_RECORD + job_entry(job_ids[2], 7, [download_file], errors=[error], changed=CREATED + MINUTE, expires=never),
        JOB_RECORD + job_entry(job_ids[3], 7, [download_file], errors=[old_error], changed=CREATED + MINUTE, expires=never),
        # A record that was cut off behind its files, one with a state that there isn't, and one with such a type
        JOB_RECORD + job_entry(job_ids[4], 0, [download_file]).split(TRANSFER_MARKER)[0] + TRANSFER_MARKER + struct.pack("<I", 1) + download_file,
        JOB_RECORD + job_entry(job_ids[5], 77, [download_file]),
        JOB_RECORD + job_entry(job_ids[5], 0, [download_file], job_type=77),
    )}
    created = "2016-02-15T08:53:20Z"
    expected = [
        (JOB_ID, "upload", "transient_error", "Pr\u00fcfung", created, "2016-02-15T08:55:20Z", [(source, 5, None)]),
        (job_ids[0], "download", "error", "Smoke test", created, "2016-02-15T08:56:20Z", [(destination, 5, 10)]),
        (job_ids[1], "download", "error", "Smoke test", created, "2016-02-15T08:57:20Z", [(destination, 5, 10)]),
        (job_ids[2], "download", "acknowledged", "Smoke test", created, "2016-02-15T08:54:20Z", [(destination, 5, 10)]),
        (job_ids[3], "download", "acknowledged", "Smoke test", created, "2016-02-15T08:54:20Z", [(destination, 5, 10)]),
        (job_ids[4], "download", "queued", "Smoke test", None, None, [(destination, 5, 10)]),
    ]

    exit_code, jobs, output = parse_directory(exe, directory, "records", contents)
    found = [
        job + (fields(files or [], "DestFile", "DownloadByteSize", "TransferByteSize"),)
        for *job, files in fields(jobs, "JobId", "JobType", "JobState", "JobName", "CreationTime", "ModifiedTime", "Files")
        for job in [tuple(job)]
    ]
    print(f"upload, errors and damaged jobs: exit code {exit_code}, jobs {ascii(found)}")
    if exit_code != 0 or found != expected:
        return [f"the log with an upload, errors and damaged jobs gave exit code {exit_code} and {ascii(found)}: {output}"]
    return []


def check_long_records(exe, directory):
    """Parses a log that is made up of blocks, with records that are stored apart from their rows. Returns what is wrong with the results."""
    first_file, long_file, unlisted_file = (
        uuid.UUID(f"0000000{number}-0000-0000-0000-000000000000").bytes_le for number in (1, 2, 3)
    )
    address = "http://example.com/" + "a" * 5000
    command = "C:\\Temp\\" + "c" * 5000 + ".exe"
    entries = (
        file_row(first_file, file_entry("C:\\Temp\\1.bin", "http://example.com/old"))
        # A redirected download: the log has the changed record without the row
        + separate_record(7, FILE_RECORD + file_entry("C:\\Temp\\1.bin", "http://example.com/new"))
        # A record without its second part, in front of another one with the same number, which has one
        + separate_record(8, FILE_RECORD + file_entry("C:\\Temp\\0.bin", address))[:40 + 18 + RECORD_PART_SIZE]
        + separate_record(8, FILE_RECORD + file_entry("C:\\Temp\\2.bin", address))
        + long_file + ROW_WITH_NUMBER + struct.pack("<Q", 8) + bytes(100)
        # The number is used again for another record
        + separate_record(8, FILE_RECORD + file_entry("C:\\Temp\\3.bin"))
        + unlisted_file + ROW_WITH_NUMBER + struct.pack("<Q", 8) + bytes(100)
        + separate_record(9, JOB_RECORD + job_entry(JOB_ID, 6, [first_file, long_file], command=command))
        + bytes(100)
    )
    redirected = ("C:\\Temp\\1.bin", "http://example.com/new", ["http://example.com/old"])
    # The rest of an older log, which this one was written over, still has the job from before
    blocks = log_blocks(1, 5, entries)
    contents = {"edb.log": bytes(4096) + blocks + log_blocks(1 + len(blocks) // 4096, 4, JOB_RECORD + job_entry(JOB_ID, 0, [first_file]))}
    expected = [
        (JOB_ID, "queued", None, [redirected]),
        (None, None, None, [("C:\\Temp\\3.bin", SOURCE_URL, None)]),
        (JOB_ID, "transferred", command, [redirected, ("C:\\Temp\\2.bin", address, None)]),
    ]

    exit_code, jobs, output = parse_directory(exe, directory, "long records", contents)
    found = [
        (*job, fields(files or [], "DestFile", "SourceURL", "OtherURLs"))
        for *job, files in fields(jobs, "JobId", "JobState", "CommandExecuted", "Files")
    ]
    print(f"long records: exit code {exit_code}, {len(found)} jobs, as expected: {found == expected}")
    if exit_code != 0 or found != expected:
        return [f"the log with long records gave exit code {exit_code} and {ascii(found)}: {output}"]
    return []


def check_old_files(exe, directory):
    """Parses an old database with jobs that have several files, some of them damaged. Returns what is wrong with the results."""
    other_job_id, damaged_job_id, finished_job_id = (JOB_ID.replace("0f0e", part) for part in ("1f1e", "2f2e", "3f3e"))
    # The library takes the numbers of files for these sizes
    files = [
        ("C:\\Temp\\1.bin", SOURCE_URL, 800, 800),
        ("\\\\server\\share\\2.bin", SOURCE_URL, 0x3A, 0x3A00),
        ("\\\\?\\C:\\Temp\\3.bin", "\\\\server\\share\\3.bin", 5, 200000),
        # Copied from a path on the same machine
        ("C:\\Temp\\4.exe", "C:\\Windows\\System32\\cmd.exe", 5, 5),
        ("C:\\Temp\\5.bin", SOURCE_URL, 5, 5),
    ]
    contents = {"qmgr0.dat": old_database(
        24, OLD_DATABASES[3][2],
        job_entry(JOB_ID, 6, [file_entry(*file) for file in files]),
        job_entry(other_job_id, 0, [file_entry(*files[0])], expires=(1 << 64) - 1),
        # The length of the first name is overwritten in two of them
        job_entry(damaged_job_id, 3, [b"\xff" * 4 + file_entry(*files[0])[4:], file_entry(*files[1]), b"\xff" * 4 + file_entry(*files[0])[4:], *(file_entry(*file) for file in files[2:])]),
        # A finished job has no temporary file, and the first file of a list can have a time in front of it
        job_entry(finished_job_id, 7, [struct.pack("<Q", CREATED) + file_entry(*files[3], temporary="")]),
    )}
    expected = [
        (JOB_ID, "transferred", files), (other_job_id, "queued", files[:1]), (damaged_job_id, "suspended", files[1:]),
        (finished_job_id, "acknowledged", files[3:4]),
    ]

    exit_code, jobs, output = parse_directory(exe, directory, "old files", contents)
    found = [
        (job_id, state, fields(job_files or [], "DestFile", "SourceURL", "DownloadByteSize", "TransferByteSize"))
        for job_id, state, job_files in fields(jobs, "JobId", "JobState", "Files")
    ]
    print(f"several files in an old database: exit code {exit_code}, jobs {found}")
    if exit_code != 0 or found != expected:
        return [f"the old database with several files gave exit code {exit_code} and {found}: {output}"]
    return []


def glibc_needed(path):
    """Returns the newest glibc symbol version an ELF file needs, or None."""
    exit_code, output = run(["objdump", "-p", path])
    if exit_code != 0:
        raise RuntimeError(f"objdump -p {path} exited with {exit_code}: {output}")
    versions = re.findall(r"\bGLIBC_(\d+(?:\.\d+)+)", output)
    return max((tuple(int(part) for part in version.split(".")) for version in versions), default=None)


def glibc_needed_by(exe, archive):
    """Returns the newest glibc version the exe and each binary it bundles need."""
    needed = {os.path.basename(exe): glibc_needed(exe)}
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "binary")
        for name, (*_, typecode) in archive.toc.items():
            if typecode == PKG_ITEM_BINARY:
                with open(path, "wb") as file_object:
                    file_object.write(archive.extract(name))
                needed[name] = glibc_needed(path)
    return needed


def dotted(version):
    return ".".join(str(part) for part in version) if version else "none"


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return 2

    exe = os.path.abspath(sys.argv[1])
    failures = []

    exit_code, output = run([exe, "-h"])
    print(f"-h: exit code {exit_code}")
    if exit_code != 0 or "--no-sid-lookup" not in output:
        failures.append(f"-h exited with {exit_code} or does not offer --no-sid-lookup")

    with tempfile.TemporaryDirectory() as directory:
        zeros = os.path.join(directory, "zeros.db")
        with open(zeros, "wb") as file_object:
            file_object.write(bytes(65536))
        out = os.path.join(directory, "zeros.json")

        exit_code, output = run(
            [exe, "-i", zeros, "-o", out, "--carvedb", "--no-sid-lookup"]
        )
        document = None
        if os.path.isfile(out):
            with open(out, encoding="utf-8") as file_object:
                document = json.load(file_object)
        print(f"zero-filled file: exit code {exit_code}, output {document}")
        # Cyber Triage reports an unreadable database from the exit code
        if exit_code != 1 or document is not None:
            failures.append(
                f"a zero-filled file gave exit code {exit_code} and {document}, "
                "expected exit code 1 and no output"
            )

        failures.extend(check_old_databases(exe, directory))
        failures.extend(check_directory(exe, directory))
        failures.extend(check_matching(exe, directory))
        failures.extend(check_records(exe, directory))
        failures.extend(check_long_records(exe, directory))
        failures.extend(check_old_files(exe, directory))

    archive = CArchiveReader(exe)
    names = [name.lower() for name in archive.toc]
    missing = [name for name in BUNDLED if not any(name in entry for entry in names)]
    print(f"archive: {len(names)} entries, missing {missing}")
    if missing:
        failures.append(f"the exe does not bundle {missing}")

    if sys.platform.startswith("linux"):
        needed = glibc_needed_by(exe, archive)
        newest = max(filter(None, needed.values()), default=None)
        too_new = sorted(
            f"{name} ({dotted(version)})" for name, version in needed.items() if version and version > OLDEST_GLIBC
        )
        print(f"glibc: newest needed {dotted(newest)}, allowed {dotted(OLDEST_GLIBC)}, too new {too_new}")
        if newest is None:
            failures.append("objdump found no glibc versions, so the glibc check did not run")
        elif too_new:
            failures.append(f"these need a glibc newer than {dotted(OLDEST_GLIBC)}: {too_new}")

    for failure in failures:
        print(f"FAIL: {failure}")
    if not failures:
        print("PASS")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
