"""Test parser functionality, especially file event filtering."""

import pytest

from ...parser import _parse_filetracer
from ...models import FileCreateEvent, FileDeleteEvent, FileChangeEvent, FileAccessEvent


class TestFileCreateEventFiltering:
    """Test that NtCreateFile is correctly filtered by CreateDisposition."""

    def test_file_open_should_not_create_event(self):
        """FILE_OPEN should not create FileCreateEvent."""
        raw_open = {
            "Method": "NtCreateFile",
            "CreateDisposition": "FILE_OPEN",
            "FileName": "test.txt",
            "EventUID": 0x100,
            "TimeStamp": "123456.0",
            "PID": 1234,
            "ProcessName": "test.exe",
        }
        event = _parse_filetracer(raw_open)
        assert event is None, "FILE_OPEN should not create FileCreateEvent"

    def test_file_overwrite_should_not_create_event(self):
        """FILE_OVERWRITE should not create FileCreateEvent."""
        raw_overwrite = {
            "Method": "NtCreateFile",
            "CreateDisposition": "FILE_OVERWRITE",
            "FileName": "test.txt",
            "EventUID": 0x101,
            "TimeStamp": "123456.1",
            "PID": 1234,
            "ProcessName": "test.exe",
        }
        event = _parse_filetracer(raw_overwrite)
        assert event is None, "FILE_OVERWRITE should not create FileCreateEvent"

    def test_file_create_should_create_event(self):
        """FILE_CREATE should create FileCreateEvent."""
        raw_create = {
            "Method": "NtCreateFile",
            "CreateDisposition": "FILE_CREATE",
            "FileName": "test.txt",
            "EventUID": 0x102,
            "TimeStamp": "123456.2",
            "PID": 1234,
            "ProcessName": "test.exe",
        }
        event = _parse_filetracer(raw_create)
        assert event is not None, "FILE_CREATE should create FileCreateEvent"
        assert isinstance(event, FileCreateEvent)
        assert event.create_disposition == "FILE_CREATE"

    def test_file_supersede_should_create_event(self):
        """FILE_SUPERSEDE should create FileCreateEvent."""
        raw_supersede = {
            "Method": "NtCreateFile",
            "CreateDisposition": "FILE_SUPERSEDE",
            "FileName": "test.txt",
            "EventUID": 0x103,
            "TimeStamp": "123456.3",
            "PID": 1234,
            "ProcessName": "test.exe",
        }
        event = _parse_filetracer(raw_supersede)
        assert event is not None, "FILE_SUPERSEDE should create FileCreateEvent"
        assert isinstance(event, FileCreateEvent)
        assert event.create_disposition == "FILE_SUPERSEDE"

    def test_file_open_if_should_create_event(self):
        """FILE_OPEN_IF should create FileCreateEvent (conservative approach)."""
        raw_open_if = {
            "Method": "NtCreateFile",
            "CreateDisposition": "FILE_OPEN_IF",
            "FileName": "test.txt",
            "EventUID": 0x104,
            "TimeStamp": "123456.4",
            "PID": 1234,
            "ProcessName": "test.exe",
        }
        event = _parse_filetracer(raw_open_if)
        assert event is not None, "FILE_OPEN_IF should create FileCreateEvent (conservative)"
        assert isinstance(event, FileCreateEvent)
        assert event.create_disposition == "FILE_OPEN_IF"

    def test_file_overwrite_if_should_create_event(self):
        """FILE_OVERWRITE_IF should create FileCreateEvent (conservative approach)."""
        raw_overwrite_if = {
            "Method": "NtCreateFile",
            "CreateDisposition": "FILE_OVERWRITE_IF",
            "FileName": "test.txt",
            "EventUID": 0x105,
            "TimeStamp": "123456.5",
            "PID": 1234,
            "ProcessName": "test.exe",
        }
        event = _parse_filetracer(raw_overwrite_if)
        assert event is not None, "FILE_OVERWRITE_IF should create FileCreateEvent (conservative)"
        assert isinstance(event, FileCreateEvent)
        assert event.create_disposition == "FILE_OVERWRITE_IF"

    def test_nt_open_file_should_not_create_event(self):
        """NtOpenFile should never create FileCreateEvent."""
        raw_nt_open = {
            "Method": "NtOpenFile",
            "FileName": "test.txt",
            "EventUID": 0x106,
            "TimeStamp": "123456.6",
            "PID": 1234,
            "ProcessName": "test.exe",
        }
        event = _parse_filetracer(raw_nt_open)
        assert event is None, "NtOpenFile should not create any event"

    def test_nt_delete_file_should_create_delete_event(self):
        """NtDeleteFile should create FileDeleteEvent."""
        raw_delete = {
            "Method": "NtDeleteFile",
            "FileName": "test.txt",
            "EventUID": 0x107,
            "TimeStamp": "123456.7",
            "PID": 1234,
            "ProcessName": "test.exe",
        }
        event = _parse_filetracer(raw_delete)
        assert event is not None, "NtDeleteFile should create FileDeleteEvent"
        assert isinstance(event, FileDeleteEvent)

    def test_nt_set_information_file_should_create_change_event(self):
        """NtSetInformationFile should create FileChangeEvent."""
        raw_change = {
            "Method": "NtSetInformationFile",
            "FileName": "test.txt",
            "EventUID": 0x108,
            "TimeStamp": "123456.8",
            "PID": 1234,
            "ProcessName": "test.exe",
        }
        event = _parse_filetracer(raw_change)
        assert event is not None, "NtSetInformationFile should create FileChangeEvent"
        assert isinstance(event, FileChangeEvent)

    def test_unknown_method_should_return_none(self):
        """Unknown methods should return None."""
        raw_unknown = {
            "Method": "UnknownMethod",
            "FileName": "test.txt",
            "EventUID": 0x109,
            "TimeStamp": "123456.9",
            "PID": 1234,
            "ProcessName": "test.exe",
        }
        event = _parse_filetracer(raw_unknown)
        assert event is None, "Unknown methods should return None"

    def test_empty_create_disposition_treated_as_create(self):
        """Empty CreateDisposition should be treated conservatively as create."""
        raw_empty = {
            "Method": "NtCreateFile",
            "CreateDisposition": "",
            "FileName": "test.txt",
            "EventUID": 0x10a,
            "TimeStamp": "123456.10",
            "PID": 1234,
            "ProcessName": "test.exe",
        }
        event = _parse_filetracer(raw_empty)
        assert event is not None, "Empty CreateDisposition should conservatively create FileCreateEvent"
        assert isinstance(event, FileCreateEvent)

    def test_combined_disposition_with_create_should_create_event(self):
        """Combined disposition with FILE_OVERWRITE_IF should create FileCreateEvent."""
        raw_combined = {
            "Method": "NtCreateFile",
            "CreateDisposition": "FILE_OPEN | FILE_OVERWRITE | FILE_OVERWRITE_IF",
            "FileName": "test.txt",
            "EventUID": 0x10b,
            "TimeStamp": "123456.11",
            "PID": 1234,
            "ProcessName": "test.exe",
        }
        event = _parse_filetracer(raw_combined)
        assert event is not None, "Combined disposition with FILE_OVERWRITE_IF should create FileCreateEvent"
        assert isinstance(event, FileCreateEvent)

    def test_combined_pure_access_disposition_should_not_create_event(self):
        """Combined disposition with only FILE_OPEN and FILE_OVERWRITE should not create FileCreateEvent."""
        raw_pure_access = {
            "Method": "NtCreateFile",
            "CreateDisposition": "FILE_OPEN | FILE_OVERWRITE",
            "FileName": "test.txt",
            "EventUID": 0x10c,
            "TimeStamp": "123456.12",
            "PID": 1234,
            "ProcessName": "test.exe",
        }
        event = _parse_filetracer(raw_pure_access)
        assert event is None, "Combined pure access disposition should not create FileCreateEvent"

    def test_prefetch_file_with_combined_disposition_should_not_trigger_rule(self):
        """Prefetch .pf files should not trigger executable creation even with combined disposition."""
        raw_prefetch = {
            "Method": "NtCreateFile",
            "CreateDisposition": "FILE_OPEN | FILE_OVERWRITE | FILE_OVERWRITE_IF",
            "FileName": "C:\\Windows\\Prefetch\\TASKHOSTW.EXE-3E0B74C8.pf",
            "EventUID": 0x10d,
            "TimeStamp": "123456.13",
            "PID": 1234,
            "ProcessName": "test.exe",
        }
        event = _parse_filetracer(raw_prefetch)
        # This creates FileCreateEvent (due to FILE_OVERWRITE_IF), but sigma rules should filter .pf files
        assert event is not None, "Prefetch file creates FileCreateEvent due to FILE_OVERWRITE_IF"
        assert isinstance(event, FileCreateEvent)
        assert ".pf" in event.target_filename, "Prefetch file should be in target_filename"
