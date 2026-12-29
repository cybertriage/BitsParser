# Copyright 2021 FireEye, Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with
# the License. You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on 
# an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the 
# specific language governing permissions and limitations under the License.


import io
import os
import re
import sys
import json
import struct
import hashlib
import argparse
import datetime
import traceback
import unicodedata

from ese.ese import DamagedTable, ESENT_DB

# On Windows advapi32 will be used to resolve SIDs
try:
    import advapi32
except Exception:
    pass

import bits
import bits.carver
from bits.const import FILE_HEADER, JOB_DELIMITERS, QUEUE_HEADER
from bits.helpers.fields import FileTime, PascalUtf16
from bits.structs import CONTROL, ERROR, FILE, JOB, METADATA, QUEUE
from construct import Array, Construct, ConstructError, Embedded, Int32ul, Int64ul, Struct, this


# The library has no job delimiter for Windows XP (NT 5.1)
JOB_DELIMITERS[0] = 'DD63784CCDD8F74A82EF8553C0B640C4'


class UntilMarker(Construct):
    """ Everything up to a marker. The library's DelimitedField does the same, but one byte at a time, which took most of the run time """

    def __init__(self, marker):
        super().__init__()
        self.marker = marker


    def _parse(self, stream, context, path):
        start = stream.tell()
        length = stream.read().find(self.marker)
        if length < 0:
            raise ConstructError('Marker not found')
        stream.seek(start)
        return stream.read(length)


class FileStart(Construct):
    """
    Goes to where a file entry starts: at its destination, which has its length in front and is a path with a drive letter or a server.
    The library looks for the first colon instead, which a server's path doesn't have, and which can be any byte in front of a second file.
    """

    PATH = re.compile(b'(?=(....)(?:[A-Za-z]\0:|\\\\\0\\\\)\0)', re.DOTALL)
    # The drive and the volume at the end of an entry look like a path and a server's address
    ADDRESS = re.compile(rb'[A-Za-z][A-Za-z0-9+.-]*://|\\\\(?!\?\\Volume)')
    NO_NAME = b'\1\0\0\0\0\0'

    @classmethod
    def find_all(cls, data):
        """ Yields the positions where a file entry can start """
        for match in cls.PATH.finditer(data):
            # The address follows. Without one this is another path, such as the temporary file of an entry that is partly overwritten.
            address = match.start() + 4 + struct.unpack('<I', match.group(1))[0] * 2
            # The source can be a local path too, and then the temporary file follows it. Its name is empty when the job is finished.
            local = cls.PATH.match(data, address)
            if local:
                temporary = address + 4 + struct.unpack('<I', local.group(1))[0] * 2
                local = cls.PATH.match(data, temporary) or data.startswith(cls.NO_NAME, temporary)
            if match.start() == 0 or local or cls.ADDRESS.match(data[address + 4:address + 68].replace(b'\0', b'')):
                yield match.start()


    def _parse(self, stream, context, path):
        start = stream.tell()
        for position in self.find_all(stream.read()):
            stream.seek(start + position)
            return
        raise ConstructError('No file entry found')


# FILE is changed in place because the library's own modules use the same object
FILE.subcons[0:2] = [FileStart()]
# A file record of qmgr.db starts with the destination, so there is nothing to search for
FILE10 = Struct(*FILE.subcons[1:])


def read_files(data, count):
    """ Reads up to this many file entries of a job in qmgr0.dat or qmgr1.dat. One that is damaged is left out. """
    files = []
    end = 0
    stream = io.BytesIO(data)
    for start in FileStart.find_all(data):
        if len(files) >= count:
            break
        if start < end:
            continue
        stream.seek(start)
        try:
            files.append(FILE10.parse_stream(stream))
        except Exception:
            continue
        end = stream.tell()
    return files


# Marks a qmgr0.dat or qmgr1.dat file
QMGR_SIGNATURE = bytes.fromhex(FILE_HEADER)


# XFER_HEADER defined as bytes
XFER_HEADER = b'\x36\xDA\x56\x77\x6F\x51\x5A\x43\xAC\xAC\x44\xA2\x48\xFF\xF3\x4D'


QUEUE.subcons[0] = 'header' / UntilMarker(bytes.fromhex(FILE_HEADER))
QUEUE.subcons[4] = 'jobs' / UntilMarker(bytes.fromhex(QUEUE_HEADER))
QUEUE.subcons[6] = 'unknown' / UntilMarker(bytes.fromhex(FILE_HEADER))
CONTROL.subcons[-1] = 'access_token' / UntilMarker(XFER_HEADER)
JOB.subcons[3] = 'files' / UntilMarker(XFER_HEADER)


def rcarve_pascal_utf16(data, *fields):
    """ Reads texts from the end of the data backwards. The same as the library's own function, which reads the rest of the data again at every step. """
    texts = {}
    for field in fields:
        for start in range(len(data) - 4, -1, -2):
            if start + 4 + int.from_bytes(data[start:start+4], 'little') * 2 <= len(data):
                texts[field] = PascalUtf16().parse(data[start:])
                data = data[:start]
                break
        else:
            # The start of this text is overwritten. Take what is left of it.
            start = len(data)
            try:
                while start > 2:
                    data[start-2:start].replace(b'\0', b'').decode()
                    start -= 2
            except UnicodeDecodeError:
                pass
            rest = data[start:].replace(b'\0', b'').decode()
            if rest:
                texts[field] = rest
            return texts, None
    return texts, data


bits.carver.rcarve_pascal_utf16 = rcarve_pascal_utf16


def carve_sections(data):
    """ Reads what is left of a job. The same as the library's own function, which tries every byte that follows a damaged file. """
    job = {}
    lost_bytes = 0
    for section in reversed([section for section in data.split(XFER_HEADER) if section.strip(b'\0')]):
        file_count = int.from_bytes(section[:4], 'little')
        files = read_files(section[4:], file_count) if file_count * 37 < len(section) else []
        if files:
            job.update(file_count=file_count, files=files)
            continue
        try:
            job.update(METADATA.parse(section))
            continue
        except (OverflowError, ConstructError):
            pass
        remains = bits.carver.deep_carving(section)
        job.update(remains)
        if not remains:
            lost_bytes += len(section)
    return job, lost_bytes


bits.bits.carve_sections = carve_sections


class PossibleTime(FileTime):
    """ A time, or None if there can't be such a one, so that the rest of a damaged record is kept """

    def _decode(self, obj, context):
        try:
            return super()._decode(obj, context)
        except OverflowError:
            return None


# The library's own METADATA stays as it is. Its carving tells by an impossible time that something is not a job's metadata.
TIME_FIELDS = ('ctime', 'mtime', 'other_time0', 'other_time1', 'other_time2')
METADATA_FIELDS = [field.name / PossibleTime(Int64ul) if field.name in TIME_FIELDS else field for field in METADATA.subcons]
JOB.subcons[-1] = Embedded(Struct(*METADATA_FIELDS))


# An error in qmgr.db has a 4-byte code instead of 8. Windows 10 version 1709 still had 8.
ERROR10 = Struct('code' / Int32ul, *ERROR.subcons[1:])
JOB10 = Struct(*JOB.subcons[:-1], Embedded(Struct(METADATA_FIELDS[0], 'errors' / Array(this.error_count, ERROR10), *METADATA_FIELDS[2:])))
JOB10_TYPES = {0: 'download', 1: 'upload', 2: 'upload_reply'}


# File and job delimiter constants for Windows 10
WIN10_FILE_DELIMITER = b'\xE4\xCF\x9E\x51\x46\xD9\x97\x43\xB7\x3E\x26\x85\x13\x05\x1A\xB2'
WIN10_JOB_DELIMITERS = [
    b'\xA1\x56\x09\xE1\x43\xAF\xC9\x42\x92\xE6\x6F\x98\x56\xEB\xA7\xF6',
    b'\x9F\x95\xD4\x4C\x64\x70\xF2\x4B\x84\xD7\x47\x6A\x7E\x62\x69\x9F',
    b'\xF1\x19\x26\xA9\x32\x03\xBF\x4C\x94\x27\x89\x88\x18\x95\x88\x31',
    b'\xC1\x33\xBC\xDD\xFB\x5A\xAF\x4D\xB8\xA1\x22\x68\xB3\x9D\x01\xAD',
    b'\xd0\x57\x56\x8f\x2c\x01\x3e\x4e\xad\x2c\xf4\xa5\xd7\x65\x6f\xaf',
    b'\x50\x67\x41\x94\x57\x03\x1d\x46\xa4\xcc\x5d\xd9\x99\x07\x06\xe4'
]
WIN10_JOB_START = re.compile(b'|'.join(re.escape(delimiter) for delimiter in WIN10_JOB_DELIMITERS))
WIN10_RECORD_START = re.compile(b'|'.join(re.escape(delimiter) for delimiter in (*WIN10_JOB_DELIMITERS, WIN10_FILE_DELIMITER)))


# Where a job is from, by age
DATABASE_REMAINS, LOG, DATABASE = range(3)


# What a row of the database has between its GUID and its record. A long record is stored apart, and the row has its number instead.
ROW_WITH_RECORD = b'\xFE\x00\x01\x04\x00\x01'
ROW_WITH_NUMBER = re.compile(b'(?=(.{16})\xFE\x00\x01\x04\x00\x05(.{8}))', re.DOTALL)
# A separate record is cut into parts. In front of each is its key: the record's number and the part's offset. The number has 4 bytes in a database that an older Windows made.
RECORD_PART_SIZE = 4050
# A very long one is written in steps of this size, which don't end where a part does
RECORD_STEP_SIZE = 16384
RECORD_KEY_SIZES = (12, 8)
DATABASE_PAGE_SIZE = 16384
DATABASE_PAGE_HEADER_SIZE = 80
# The transaction logs consist of blocks. Each starts with a header, which is longer when the block goes on with an entry of the one before.
LOG_BLOCK_SIZE = 4096
LOG_HEADER_SIZE = 40
LOG_CONTINUED = 0x4D
LOG_CONTINUED_HEADER_SIZE = 43


def is_plausible(time):
    """ Tells a job's time from what a damaged or misread record has in its place """
    return time is not None and 2000 <= time.year < 2100


def is_readable(text):
    """ Checks for characters that are in no path, address or name, as a damaged record has them. A character that isn't visible can be in one, such as a wide space or one that turns the direction of the text around. """
    return text.isprintable() or not any(unicodedata.category(c) in ('Cc', 'Cs', 'Co', 'Cn') for c in text)


class BitsParser:

    def __init__(self, queue_dir, carve_db, carve_all, out_file, sid_lookup=True):

        self.queue_dir = queue_dir
        self.carve_db_files = carve_db
        self.carve_all_files = carve_all
        self.out_file = out_file
        self.sid_lookup = sid_lookup
        # Set when a file could not be read, so the exit code reports it
        self.failed = False

        self.sid_user_cache = {}
        # The unique jobs of all files by their age (see add_jobs) and hash, written together at the end
        self.jobs = {}
        # The active file entries of the database by their GUID
        self.file_entries = {}
        # The carved file entries of all files, the newest by their GUID. A job and its files can be in different logs, and a job can be there more than once.
        self.all_file_entries = {}
        # The same for each path, as a list of GUID and entry
        self.carved_file_entries = {}
        # The addresses that each file had, by its GUID and destination, as a dictionary to keep their order
        self.addresses = {}
        # The files that are databases by what is in them, whatever their name is
        self.databases = set()
        # The GUIDs of the files that belong to a job
        self.used_files = set()
        # The IDs of all jobs, to tell their rows from those of the files
        self.job_ids = set()
        # Assume files are from Windows 10 by default -- will be verified later
        self.is_win_10 = True


    def get_username_from_sid(self, sid):
        """ Returns the username associated with the given SID by calling LookupAccountSid """

        # The lookup runs against the accounts of this machine, not the one the database came from
        if not self.sid_lookup:
            return None

        # Cache usernames to improve efficiency with repeated lookups
        if sid in self.sid_user_cache:
            return self.sid_user_cache[sid]
        try:
            name, domain, _ = advapi32.LookupAccountSid(advapi32.ConvertStringSidToSid(sid))
            username = domain+"\\"+name
            self.sid_user_cache[sid] = username
            return username
        except Exception as e:
            print(f'Failed to resolve sid {sid}: ' + str(e), file=sys.stderr)
            self.sid_user_cache[sid] = None
            return None


    def is_qmgr_database(file_data):
        """ Checks for the signature of a qmgr database that is not an ESE database (before Windows 10 version 1709) """
        # Since Windows 8.1 there is an 8-byte counter in front of the signature
        return QMGR_SIGNATURE in (file_data[0x10:0x20], file_data[0x18:0x28])


    def is_qmgr10_database(file_data):
        """ Attempts to locate ESE database magic number found in Windows 10 qmgr databases """
        if file_data[4:8] == b'\xEF\xCD\xAB\x89':
            return True
        return False


    def has_database_name(file_path):
        """ Checks if the file is named like a BITS database: qmgr.db, or qmgr0.dat and qmgr1.dat on older systems """
        return os.path.basename(file_path).lower() in ('qmgr.db', 'qmgr0.dat', 'qmgr1.dat')


    def is_database(self, file_path):
        """ Checks if the file is a BITS database by what was found in it, or by its name if it is too damaged for that """
        return file_path in self.databases or BitsParser.has_database_name(file_path)


    def age_order(name):
        """ Sort key for the files of a queue directory, from the oldest jobs to the newest: edbtmp.log (a used log that is kept to be written again), edb00001.log and up, edb.log, and the databases, with the format that Windows 10 changed to last """
        name = name.lower()
        return (BitsParser.has_database_name(name), name in ('edb.log', 'qmgr.db'), name != 'edbtmp.log', name)


    def load_qmgr_jobs(self, file_path):
        """ Processes the given qmgr database file with ANSSI-FR, parses jobs (possibly carves jobs), and returns a list of discovered jobs. """

        analyzer = bits.Bits.load_file(file_path)
        jobs = []
        if self.carve_db_files or self.carve_all_files:
            jobs.extend(BitsJob(job, self) for job in analyzer.carve())
        # The active jobs go last, as the newest
        jobs.extend(BitsJob(job, self) for job in BitsParser.parse_qmgr_jobs(analyzer))
        return jobs


    @staticmethod
    def parse_qmgr_jobs(analyzer):
        """ Parses the active jobs. The library's own function finds the files of a job by a number that is in some sizes too, and loses these files. """
        if not analyzer.delimiter:
            return
        for job_data in analyzer._bits_data.split(analyzer.delimiter):
            try:
                job = dict(JOB.parse(job_data))
            except Exception:
                continue
            job['files'] = read_files(job['files'], job['file_count'])
            if len(job['files']) < job['file_count']:
                print(f"Found {len(job['files'])} of the {job['file_count']} files of job {job['job_id']}", file=sys.stderr)
            yield job


    def load_non_qmgr_jobs(self, file_path):
        """ Attempts to "carve" jobs from non-qmgr files (sometimes job remnants can be found in other files) """

        jobs = []
        analyzer = bits.Bits()
        # Search for the XFER header and get 2KB of data around it
        for sample in bits.sample_disk(file_path, XFER_HEADER, 2048):
            analyzer.append_data(sample)
        # Attempt to parse jobs from memory block
        analyzer.guess_info()
        for job in analyzer:
            jobs.append(BitsJob(job, self))
        return jobs


    @staticmethod
    def parse_qmgr10_job_entry(job_data):
        """ Parses a job entry of a Win10 qmgr database. Nothing in it tells the size of its errors, so it is the one that gives sensible times. """
        entries = []
        for layout in (JOB10, JOB):
            try:
                entry = layout.parse(job_data)
            except Exception:
                continue
            times = [name for name in ('ctime', 'mtime') if is_plausible(entry[name])]
            possible = all(entry[name] is not None for name in TIME_FIELDS)
            if possible and len(times) == 2 and entry.ctime <= entry.mtime:
                return entry
            entries.append(((possible, len(times)), entry))
        if not entries:
            raise ValueError('Not a job entry')

        # The record is damaged, or the clock was set back. Take the size that gives no impossible times, and then the one that gives more sensible ones.
        _, entry = max(entries, key=lambda item: item[0])
        for name in ('ctime', 'mtime'):
            if not is_plausible(entry[name]):
                entry[name] = None
        return entry


    @staticmethod
    def read_file_references(job_data):
        """ Returns the GUIDs of a job's files, and whether some are missing because the data ends before """
        sections = job_data.split(XFER_HEADER)
        if len(sections) < 2 or len(sections[1]) < 4:
            return [], True
        end = 4 + struct.unpack_from("<L", sections[1])[0] * 16
        guids = [sections[1][start:start+16] for start in range(4, min(end, len(sections[1]) - 15), 16)]
        return guids, end > len(sections[1])


    def parse_qmgr10_job(self, job_data, size=None):
        """Attempt to parse job data from the Win10 qmgr database. If only its start is sure to be in one piece, size is how much."""
        # Skip small entires that are not valid
        if len(job_data) < 128:
            return None
        try:

            # Because it can be expensive to parse a JOB structure if the data is not valid,
            # do a simple check to see if the job name length is valid
            name_length = struct.unpack_from("<L", job_data, 32)[0]
            if 32 + name_length * 2 > len(job_data):
                return None

            # Parse as a JOB
            try:
                parsed_job = self.parse_qmgr10_job_entry(job_data)
            except Exception:
                # If it fails to parse as a JOB, at least try to parse as a CONTROL struct
                try:
                    parsed_job = CONTROL.parse(job_data)
                except Exception:
                    return None

            # The type is the fourth number here, not the first
            parsed_job['type'] = JOB10_TYPES.get(struct.unpack_from("<L", job_data, 12)[0])
            # The library leaves a number that it has no name for as it is. No job has one, so this is not a job.
            if not all(isinstance(parsed_job[name], str) for name in ('type', 'priority', 'state')):
                return None

            # Windows reports this time as the job's last change. The one that the library takes for it is when the job was last saved.
            parsed_job['saved'] = parsed_job.get('mtime')
            times = [parsed_job.get(name) for name in ('ctime', 'other_time0', 'mtime')]
            if all(times) and times == sorted(times):
                parsed_job['mtime'] = parsed_job['other_time0']

            # Following the JOB entry, there are usually XFER refs to FILE GUIDs
            guids, parsed_job['files_missing'] = self.read_file_references(job_data[:size])
            file_jobs = {guid: self.file_entries.get(guid) or self.all_file_entries.get(guid) for guid in guids}
            parsed_job['files_by_guid'] = {guid: file_job['files'][0] for guid, file_job in file_jobs.items() if file_job}
            parsed_job['files_missing'] |= len(parsed_job['files_by_guid']) < len(file_jobs)
            for guid, file in parsed_job['files_by_guid'].items():
                other_addresses = [address for address in self.addresses.get((guid, file.dest_fn), ()) if address != file.src_fn]
                if other_addresses:
                    file['other_src_fns'] = other_addresses
            parsed_job['files'] = list(parsed_job['files_by_guid'].values())
            self.used_files.update(parsed_job['files_by_guid'])

            # Build a BitsJob for the job entry
            new_job = BitsJob(parsed_job, self)
            return new_job
        except Exception:
            print(f'Exception occurred parsing job: ' + traceback.format_exc(), file=sys.stderr)
            return None


    def parse_qmgr10_file(self, file_data):
        """Attempt to parse file data from the Win10 qmgr database"""

        # Skip small entires that are not valid
        if len(file_data) < 256:
            return None

        # The file of an upload has a time in front of it
        for start in (0, 8):
            try:
                # Because it can be expensive to parse a FILE structure if the data is not valid,
                # do a simple check to see if the filename length is valid.
                filename_length = struct.unpack_from("<L", file_data, start)[0]
                if not filename_length or start + 4 + filename_length * 2 > len(file_data):
                    continue

                # Parse the FILE
                parsed_file = FILE10.parse(file_data[start:])
            except Exception:
                continue

            # A record that is partly overwritten can have anything there. One of the two names is enough to keep it.
            if parsed_file.dest_fn[1:2] == ':' or parsed_file.dest_fn.startswith('\\\\') or '://' in parsed_file.src_fn:
                # Build the entry of a job that has only this file
                cur_job = {'files': [parsed_file]}

                # There is usually a timestamp 29 bytes into the file structure, which appears to correlate to creation time
                time_offset = start + parsed_file.offset + 29
                if time_offset + 8 <= len(file_data) and any(file_data[time_offset:time_offset+8]):
                    cur_job['ctime'] = PossibleTime(Int64ul).parse(file_data[time_offset:])
                return cur_job
        return None


    @staticmethod
    def process_qmgr10_rows(table):
        """Given a table, processes the rows by getting data and excluding leading GUIDs"""

        # Enumerate records
        for i in range(table.get_number_of_records()):
            cur_record = table.get_record(i)
            num_values = cur_record.get_number_of_values()
            if num_values != 2:
                continue
            try:
                # Get the record Id GUID
                if cur_record.is_long_value(0):
                    guid = cur_record.get_value_data_as_long_value(0).data
                else:
                    guid = cur_record.get_value_data(0)

                # Get the record Blob data
                if cur_record.is_long_value(1):
                    val = cur_record.get_value_data_as_long_value(1).data
                else:
                    val = cur_record.get_value_data(1)

                # Return the data if it's at least 16 bytes (exclude the first 16 bytes)
                if len(val) > 16:
                    yield guid, val[16:]
            except Exception:
                pass


    def read_qmgr10_rows(self, ese, table_name):
        """ Returns the GUID and the record of each row of a table. If some can't be read, the others still are, and the exit code reports it. """
        rows = []
        errors = []
        try:
            table = ese.openTable(table_name)
            if table is None:
                raise DamagedTable('Not found')
            while True:
                try:
                    row = ese.getNextRow(table)
                    if row is None:
                        break
                    if row.get(b'Id') and row.get(b'Blob'):
                        rows.append((row[b'Id'], row[b'Blob'][16:]))
                except DamagedTable:
                    raise
                except Exception:
                    errors.append(traceback.format_exc())
        except Exception:
            errors.append(traceback.format_exc())
        if errors:
            print(f'{len(errors)} errors reading the table {table_name}, the last: {errors[-1]}', file=sys.stderr)
            self.failed = True
        return rows


    def load_qmgr10_db(self, file_data):
        """Loads the qmgr.db and attempts to enumerate the Jobs and Files tables to parse records"""
        jobs = []

        # Parse the database
        ese = ESENT_DB(file_data)

        # Enumerate files, store file entries to file_entries mapping
        for guid, file_data in self.read_qmgr10_rows(ese, "Files"):
            new_job = self.parse_qmgr10_file(file_data)
            if new_job:
                self.file_entries[guid] = new_job

        # Enumerate jobs (and correlate to files)
        for _, job_data in self.read_qmgr10_rows(ese, "Jobs"):
            # An upload has one more header in front of the one that every job has
            if job_data[:16] in WIN10_JOB_DELIMITERS:
                job_data = job_data[16:]
            new_job = self.parse_qmgr10_job(job_data)
            if new_job:
                jobs.append(new_job)

        # If any file records were not correlated to JOBs just add them as their own jobs
        for guid, file_job in self.file_entries.items():
            if guid not in self.used_files:
                jobs.append(BitsJob(file_job, self))

        self.file_entries = {}
        return jobs


    @staticmethod
    def join_log_blocks(file_data):
        """ Returns the entries of a transaction log, from the oldest to the newest, without the headers of the blocks that they are spread over """
        blocks = []
        generation = 0
        for number in range(0, (len(file_data) + LOG_BLOCK_SIZE - 1) // LOG_BLOCK_SIZE):
            block = file_data[number*LOG_BLOCK_SIZE:(number+1)*LOG_BLOCK_SIZE]
            # The header has the block's own number, so that it can be told from one that was never written
            if number and len(block) > LOG_CONTINUED_HEADER_SIZE and struct.unpack_from('<H', block, 10)[0] == number:
                generation = struct.unpack_from('<I', block, 12)[0]
                block = block[LOG_CONTINUED_HEADER_SIZE if block[LOG_HEADER_SIZE] == LOG_CONTINUED else LOG_HEADER_SIZE:]
            blocks.append((generation, block))
        # A log is written over an old one, which leaves the end of that one after its own
        blocks.sort(key=lambda item: item[0])
        return b''.join(block for _, block in blocks)


    @staticmethod
    def read_log_part(entries, position, key_size):
        """ Returns the part of a separate record that starts here in the entries of a log, or nothing """
        # In front of the key are the sizes of its two halves and of the part
        own_size, common_size, size = struct.unpack_from('<HHH', entries, position - key_size - 6)
        return entries[position:position+size] if own_size + common_size == key_size else b''


    @staticmethod
    def read_log_record(entries, position):
        """ Returns the number and the data of the separate record that starts here in the entries of a log, and where its last part ends, or None three times """
        if position < 32 or entries[position-4:position] != bytes(4):
            return None, None, None
        for key_size in RECORD_KEY_SIZES:
            record = BitsParser.read_log_part(entries, position, key_size)
            if not record:
                continue
            number = entries[position-key_size:position-4]
            end = position + len(record)
            while True:
                last_size = len(record) % RECORD_PART_SIZE
                if not last_size:
                    # The numbers are used again, so a new record with this one ends the search
                    for match in re.compile(re.escape(number) + b'(?:' + re.escape(struct.pack('>I', len(record))) + b'|\0{4})').finditer(entries, end):
                        start = match.end()
                        part = BitsParser.read_log_part(entries, start, key_size)
                        if part:
                            break
                    else:
                        break
                    if match.group().endswith(bytes(4)):
                        break
                elif len(record) % RECORD_STEP_SIZE == 0:
                    # The next step first writes the last part again, with more data. In front are its new size, the old one, and the new one again.
                    # It comes before any other record. A later one of the same job can have the same data there.
                    old_part = record[-last_size:]
                    next_record = WIN10_RECORD_START.search(entries, end)
                    match = re.compile(b'(?P<size>..)' + re.escape(struct.pack('<H', last_size)) + b'(?P=size)' + re.escape(old_part), re.DOTALL).search(
                        entries, end, next_record.start() if next_record else len(entries))
                    if not match:
                        break
                    start = match.start() + 6
                    part = entries[start:start+struct.unpack('<H', match.group('size'))[0]]
                    if not last_size < len(part) <= RECORD_PART_SIZE:
                        break
                    record = record[:-last_size]
                else:
                    break
                record += part
                end = start + len(part)
            return number, record, end
        return None, None, None


    @staticmethod
    def read_database_number(file_data, position):
        """ Returns the number of the separate record that starts here in a database, or None """
        page_start = position - position % DATABASE_PAGE_SIZE
        for own_size in range(1, max(RECORD_KEY_SIZES) + 1):
            if position - page_start < own_size + 4 or struct.unpack_from('<H', file_data, position - own_size - 2)[0] & 0x1FFF != own_size:
                continue
            key = file_data[position-own_size:position]
            if own_size not in RECORD_KEY_SIZES:
                # The keys of a page have their first bytes in common, and these are there only once, as the page's first value
                common_size = struct.unpack_from('<H', file_data, position - own_size - 4)[0] & 0x1FFF
                if own_size + common_size not in RECORD_KEY_SIZES or page_start + DATABASE_PAGE_SIZE > len(file_data):
                    continue
                value_start = struct.unpack_from('<H', file_data, page_start + DATABASE_PAGE_SIZE - 2)[0] & 0x7FFF
                key = file_data[page_start+DATABASE_PAGE_HEADER_SIZE+value_start:][:common_size] + key
            if key.endswith(bytes(4)):
                return key[:-4]
        return None


    def carve_qmgr10_file_entries(self, file_data, is_database):
        """ Attempts to carve file entries from a database or from the entries of a log. Returns a list of their GUIDs and the entries, with None for the GUID when it is unknown. """
        file_entries = []
        # Where the separate records are in this list, by their number
        separate = {}
        cur_offset = file_data.find(WIN10_FILE_DELIMITER)
        while cur_offset >= 0:
            next_offset = file_data.find(WIN10_FILE_DELIMITER, cur_offset+16)
            guid = number = record = None
            if cur_offset >= 22 and file_data[cur_offset-6:cur_offset] == ROW_WITH_RECORD:
                guid = file_data[cur_offset-22:cur_offset-6]
            elif is_database:
                number = self.read_database_number(file_data, cur_offset)
            else:
                number, record, _ = self.read_log_record(file_data, cur_offset)
            if not record:
                record = file_data[cur_offset:next_offset if next_offset > 0 else len(file_data)]

            file_job = self.parse_qmgr10_file(record[16:])
            if file_job:
                if number:
                    separate.setdefault(number, []).append((cur_offset, len(file_entries)))
                file_entries.append((guid, file_job))
            cur_offset = next_offset

        rows = {}
        for row in ROW_WITH_NUMBER.finditer(file_data):
            guid, number = row.groups()
            key = number[::-1] if number[::-1] in separate else number[3::-1]
            # The row of a job has a number too, for a record of its own table. Its GUID is the job's ID.
            if key in separate and guid not in self.job_ids:
                rows.setdefault(key, []).append((row.start(), guid))
        for number, places in rows.items():
            records = separate[number]
            # The numbers are used again. In a database, where the records are in no order, one that was used for more than one file tells nothing.
            if is_database and (len({guid for _, guid in places}) > 1 or len({file_entries[index][1]['files'][0].dest_fn for _, index in records}) > 1):
                continue
            for position, guid in places:
                # A log has the record in front of its row
                indexes = [index for start, index in records if is_database or start < position]
                if indexes:
                    file_entries[indexes[-1]] = (guid, file_entries[indexes[-1]][1])
        return file_entries


    def carve_qmgr10_records(self, file_data, is_database):
        """ Attempts to carve jobs from a database or from the entries of a log, using expected job GUIDs """
        jobs = []
        # A record also ends with the GUID that it starts with, and that of an upload has another in front, so what was read is skipped
        end = 0
        for match in WIN10_JOB_START.finditer(file_data):
            if match.start() < end:
                continue
            record = record_end = None
            if not is_database:
                _, record, record_end = self.read_log_record(file_data, match.start())
            # Without a size, only as much as one part has is sure to be in one piece
            size = len(record) if record else RECORD_PART_SIZE
            end = match.start() + min(size, RECORD_PART_SIZE) if record else end
            # Such a record goes up to the next one, as its last part can be further on
            next_match = WIN10_JOB_START.search(file_data, record_end or match.end())
            record = (record or match.group()) + file_data[record_end or match.end():next_match.start() if next_match else len(file_data)]
            start = 32 if record[16:32] in WIN10_JOB_DELIMITERS else 16
            job_data = record[start:]
            new_job = self.parse_qmgr10_job(job_data, size - start)
            if new_job:
                new_job.job_dict['Carved'] = True
                jobs.append(new_job)
        return jobs


    def load_qmgr10_jobs(self, file_data):
        """
        Attempt to parse Windows 10 qmgr jobs by carving JOB and FILE records out of the database using record identifiers.
        Unfortunately there is not a way to correlate job and file entries in Win10 qmgr databases, so we have to create separate entries for each.
        """

        # Carve deleted job and file entires if requested
        jobs = []
        if self.carve_db_files or self.carve_all_files:
            jobs.extend(self.carve_qmgr10_records(file_data, True))

        # Parse active job and file records in the database. They go last, as the newest.
        try:
            jobs.extend(self.load_qmgr10_db(file_data))
        except Exception:
            print('Exception occurred reading the active jobs: ' + traceback.format_exc(), file=sys.stderr)
            self.failed = True
        return jobs


    def add_jobs(self, file_path, jobs):
        """ Adds the jobs of one file to the output. A job that is already there moves to the end. """
        is_database = self.is_database(file_path)
        for job in jobs:
            # Skip incomplete carved jobs as they do not contain useful info
            if job.is_carved() and not job.is_useful_for_analysis():
                continue

            job.job_dict['SourceFile'] = os.path.basename(file_path)
            # What a database has left of a job is older than the logs, as changes are written to these first. Its active jobs are the newest.
            job.age = LOG if not is_database else DATABASE_REMAINS if job.is_carved() else DATABASE
            key = (job.age, job.hash)
            same = self.jobs.pop(key, None)
            # A database can have the same entry more than once, in any order. The time of the one that was saved last counts.
            if same and is_database and same.saved and (not job.saved or same.saved > job.saved):
                job = same
            self.jobs[key] = job


    @staticmethod
    def find_newest(entries):
        """
        Returns the newest of a job's entries, which are ordered by age. In the logs that is the last one, whatever its time is, as the clock can be set back.
        Between these and the databases, the time that the job was saved tells it: a database that was not closed can miss what is in the logs, and of qmgr0.dat and qmgr1.dat either can be the newer one.
        """
        never = datetime.datetime.min
        active = [job for job in entries if job.age == DATABASE]
        candidates = [(job.saved or never, job.age, job) for job in active or entries if job.age != LOG]
        logged = [job for job in entries if job.age == LOG]
        if logged:
            saved = next((job.saved for job in reversed(logged) if job.saved), never)
            # An entry without a time that follows the one that the database has is newer than that
            follows = saved != never and not logged[-1].saved
            candidates.append((saved, DATABASE + 1 if follows else LOG, logged[-1]))
        return max(reversed(candidates), key=lambda item: item[:2])[2]


    def sort_jobs(self):
        """ Returns the jobs of all files so that the last entry of each job is its newest. Only that one lists the files that an older entry has too. """
        jobs = [self.jobs[key] for key in sorted(self.jobs, key=lambda key: key[0])]
        entries_by_id = {}
        for job in jobs:
            if 'JobId' in job.job_dict:
                entries_by_id.setdefault(job.job_dict['JobId'], []).append(job)
        newest = {job_id: BitsParser.find_newest(entries) for job_id, entries in entries_by_id.items()}
        jobs.sort(key=lambda job: newest.get(job.job_dict.get('JobId')) is job)

        for job_id, entries in entries_by_id.items():
            newest[job_id].add_missing_files(entries)
            for job in entries:
                if job is not newest[job_id] and job.job_dict.get('Files') == newest[job_id].job_dict.get('Files'):
                    job.job_dict.pop('Files', None)
        return jobs


    def output_jobs(self):
        """ Writes the jobs of all files as one JSON document, to the output file if there is one and otherwise to stdout """
        document = json.dumps({"jobs": [job.job_dict for job in self.sort_jobs()]}, indent=4)
        if self.out_file:
            with open(self.out_file, "w") as f:
                print(document, file=f)
        else:
            print(document)


    def process_file(self, file_path, named_directly=False):
        """ Processes the given BITS file.  Attempts to find/parse jobs. """

        try:
            # Read the file (may need to raw read)
            print("Processing file "+file_path, file=sys.stderr)
            file_data = None
            with open(file_path, "rb") as f:
                file_data = f.read()

            # Parse as a qmgr database (support old and Win10 formats)
            jobs = []
            if BitsParser.is_qmgr_database(file_data):
                self.databases.add(file_path)
                jobs = self.load_qmgr_jobs(file_path)
            elif BitsParser.is_qmgr10_database(file_data):
                self.databases.add(file_path)
                jobs = self.load_qmgr10_jobs(file_data)

            else:
                # A directory also holds ESE logs and checkpoints, so there only a file with a database's name is an error
                if BitsParser.has_database_name(file_path) or (named_directly and not self.carve_all_files):
                    print(f'{file_path} is not a recognized BITS database', file=sys.stderr)
                    self.failed = True

                # Try to "carve" jobs if the file is not a qmgr database (and carving is enabled)
                if self.carve_all_files:
                    if self.is_win_10:
                        jobs = self.carve_qmgr10_records(BitsParser.join_log_blocks(file_data), False)
                    else:
                        jobs = self.load_non_qmgr_jobs(file_path)

            self.add_jobs(file_path, jobs)

        except Exception:
            print(f'Exception occurred processing file {file_path}: ' + traceback.format_exc(), file=sys.stderr)
            self.failed = True


    def determine_directory_architecture(self, path):
        """ Determines if the files within the directory suggest it came from a Windows 10 system or an older system """
        if os.path.exists(path + os.sep + "qmgr.db"):
            self.is_win_10 = True
        elif os.path.exists(path + os.sep + "qmgr0.dat"):
            self.is_win_10 = False


    def run(self):
        """ Finds and processes BITS database files """

        # If the queue "directory" is a file, just process the file
        named_directly = os.path.isfile(self.queue_dir)
        if named_directly:
            paths = [self.queue_dir]
        else:
            # Determine if the directory appears to belong to a Windows 10 system or an older system for carving
            self.determine_directory_architecture(self.queue_dir)
            paths = [self.queue_dir + os.sep + f for f in sorted(os.listdir(self.queue_dir), key=BitsParser.age_order)]
            paths = [path for path in paths if os.path.isfile(path)]

        if self.is_win_10 and (self.carve_db_files or self.carve_all_files):
            self.collect_file_entries(paths)
        for path in paths:
            self.process_file(path, named_directly)
        self.add_files_without_job()

        # Without output, the caller can tell that nothing could be read
        if self.jobs or not self.failed:
            self.output_jobs()


    def read_queue_files(self, paths):
        """ Yields the path of each file, whether it is a database, and its data or its entries """
        for path in paths:
            try:
                with open(path, "rb") as f:
                    file_data = f.read()
            except Exception:
                # process_file reports it
                continue
            is_database = BitsParser.is_qmgr10_database(file_data)
            yield path, is_database, file_data if is_database else BitsParser.join_log_blocks(file_data)


    def collect_file_entries(self, paths):
        """ Carves the file entries of all files. It goes before the jobs, so that a job finds its files wherever they are. """
        for path, is_database, file_data in self.read_queue_files(paths):
            if is_database:
                self.databases.add(path)
            self.job_ids.update(file_data[match.end()+16:match.end()+32] for match in WIN10_JOB_START.finditer(file_data))

        # The files that have each destination, by their GUID, as they were last
        files_by_destination = {}
        # The logs after the database, as these have what changed last. Only edbtmp.log is older.
        paths = sorted(paths, key=lambda path: (os.path.basename(path).lower() != 'edbtmp.log', not self.is_database(path)))
        for path, is_database, file_data in self.read_queue_files(paths):
            entries = []
            for guid, file_job in self.carve_qmgr10_file_entries(file_data, is_database):
                file = file_job['files'][0]
                files = files_by_destination.setdefault(file.dest_fn, {})
                if not guid and not is_database:
                    guid = BitsParser.find_changed_file(files, file)
                if guid:
                    files[guid] = file
                    self.all_file_entries[guid] = file_job
                    if file.src_fn.strip() and is_readable(file.src_fn):
                        self.addresses.setdefault((guid, file.dest_fn), {})[file.src_fn] = True
                entries.append((guid, file_job))
            if is_database or self.carve_all_files:
                self.carved_file_entries[path] = entries


    @staticmethod
    def find_changed_file(files, changed):
        """ Returns the GUID of the file that a changed entry in a log is for, or None. The log doesn't have it, only the new entry. files are those with the same destination. """
        same = [guid for guid, file in files.items() if file.tmp_fn and file.tmp_fn == changed.tmp_fn]
        if same:
            return same[-1]
        # The temporary file is not there from the start, and not at the end
        if len(files) == 1:
            (guid, file), = files.items()
            if file.src_fn == changed.src_fn and not (file.tmp_fn and changed.tmp_fn):
                return guid
        return None


    def add_files_without_job(self):
        """ Adds the carved file entries that no job has as their own jobs """
        for path, entries in self.carved_file_entries.items():
            jobs = [BitsJob(file_job, self) for guid, file_job in entries if guid not in self.used_files]
            for job in jobs:
                job.job_dict['Carved'] = True
            self.add_jobs(path, jobs)


class BitsJob:
    """
    Provides methods for reformatting parsed jobs from the ANSSI-FR library
    """

    # Mappings between types returned by ANSSI-FR library and our output fields
    FILE_MAP = dict(
        src_fn="SourceURL",
        other_src_fns="OtherURLs",
        dest_fn="DestFile",
        tmp_fn="TmpFile",
        download_size="DownloadByteSize",
        transfer_size="TransferByteSize",
        vol_guid="VolumeGUID"
    )

    JOB_MAP = dict(
        job_id="JobId",
        type="JobType",
        priority="JobPriority",
        state="JobState",
        name="JobName",
        desc="JobDesc",
        cmd="CommandExecuted",
        args="CommandArguments",
        sid="OwnerSID",
        ctime="CreationTime",
        mtime="ModifiedTime",
        carved="Carved",
        files="Files",
        queue_path="QueuePath"
    )


    def __init__(self, job, bits_parser):
        """ Initialize a BitsJob with a parsed job dictionary and a reference to BitsParser """
        self.job = job
        self.bits_parser = bits_parser
        self.hash = None
        # When the job was last saved, to tell its newest entry. A time that is still to come is from a damaged record.
        saved = job.get('saved') or job.get('mtime')
        self.saved = saved if is_plausible(saved) and saved < datetime.datetime.utcnow() + datetime.timedelta(days=1) else None

        self.job_dict = {}
        if bits_parser.carve_db_files or bits_parser.carve_all_files:
            self.job_dict = {'Carved': False}

        self.parse()


    def is_useful_for_analysis(self, cur_dict=None):
        """ Returns True if the job contains at least one "useful" field (discards useless "carved" entries) and the ctime field exists """
        useful_fields = ['SourceURL', 'DestFile', 'TmpFile', 'JobId', 'JobState', 'CommandExecuted', 'CommandArguments']

        if cur_dict is None:
            cur_dict = self.job_dict

        for k, v in cur_dict.items():
            if k in useful_fields and v:
                return True
            # Handle lists of dicts, like we have for the Files field
            if isinstance(v, list):
                for d in v:
                    if self.is_useful_for_analysis(d):
                        return True
        return False


    def is_carved(self):
        """ Simple function returns True if the job was carved """
        return self.job_dict.get('Carved') is True


    @staticmethod
    def escape(input_str):
        """ Simple escape function to eliminating control characters and the like from strings """
        if not isinstance(input_str, str) or is_readable(input_str):
            return input_str
        # A null ends the text, so in a damaged record what follows is not part of it
        return ''.join(c for c in input_str.split('\0')[0] if is_readable(c) or c in '\r\n\t')


    def parse(self):
        """
        Converts the fields in self.job into format used for output and separates file entries.
        Does some formatting and type conversion.  Also computes a hash of the job for quick comparison.
        """

        job_hash = hashlib.md5()
        for k, v in self.job.items():
            # Map the attribute name, skip empty or unmapped values
            alias = self.JOB_MAP.get(k)
            if not alias:
                continue
            elif not v or isinstance(v, str) and not v.strip():
                continue

            # The library's name for this state has a typo
            elif k == 'state' and v == 'acknowleged':
                self.job_dict[alias] = 'acknowledged'

            # Convert timestamps into normal isoformat
            elif isinstance(v, datetime.datetime):
                self.job_dict[alias] = v.replace(microsecond=0).isoformat() + 'Z'

            # If this is a SID, convert to username and set owner
            elif alias == self.JOB_MAP['sid']:
                self.job_dict[alias] = str(v)
                owner = self.bits_parser.get_username_from_sid(v)
                if owner:
                    self.job_dict["Owner"] = owner

            # The files field contains a list of files -- perform attribute mapping
            elif alias == self.JOB_MAP['files']:
                self.job_dict[alias] = [self.convert_file(file) for file in v]
            else:
                self.job_dict[alias] = v

            # Escape non-printable chars if appropriate
            self.job_dict[alias] = self.escape(self.job_dict[alias])

            # Update the object hash
            job_hash.update(str(self.job_dict[alias]).encode('utf-8', 'backslashreplace'))

        self.hash = job_hash.hexdigest()


    def add_missing_files(self, entries):
        """ Adds the files that this entry of a job is missing, because its list was cut off, from the job's other entries """
        if self.job.get('files_missing'):
            files = {guid: file for job in entries for guid, file in job.job.get('files_by_guid', {}).items()}
            files.update(self.job['files_by_guid'])
            if files:
                self.job_dict['Files'] = [self.convert_file(file) for file in files.values()]


    def convert_file(self, file):
        """ Performs the attribute mapping for a file entry. It is done once, as every copy of a job has the same entries. """
        if 'converted' not in file:
            file_dict = {}
            for k, v in file.items():
                # Map the transaction attribute name, skip empty, unmapped, or invalid values
                alias = self.FILE_MAP.get(k)
                if not alias or v is None or str(v).strip() == '' or not is_readable(str(v)):
                    continue

                # Skip a size that no file has. Windows stores -1 for one that it doesn't know.
                if isinstance(v, int) and v >= 1 << 63:
                    continue
                file_dict[alias] = v
            file['converted'] = file_dict
        return file['converted']


if __name__ == '__main__':

    parser = argparse.ArgumentParser()
    parser.add_argument('--input', '-i', default='%ALLUSERSPROFILE%\\Microsoft\\Network\\Downloader', help='Optionally specify the directory containing QMGR databases or the path to a file to process.')
    parser.add_argument('--output', '-o', help='Optionally specify a file for JSON output.  If not specified the output will be printed to stdout.')
    parser.add_argument('--carvedb', action='store_true', help='Carve deleted records from database files')
    parser.add_argument('--carveall', action='store_true', help='Carve deleted records from all other files')
    parser.add_argument('--no-sid-lookup', action='store_true', help='Do not resolve owner SIDs to account names on this machine (no "Owner" field)')
    parsed_args = parser.parse_args()

    queue_dir = os.path.expandvars(parsed_args.input)
    bits_parser = BitsParser(queue_dir, parsed_args.carvedb, parsed_args.carveall, parsed_args.output,
                             sid_lookup=not parsed_args.no_sid_lookup)
    bits_parser.run()
    sys.exit(1 if bits_parser.failed else 0)
