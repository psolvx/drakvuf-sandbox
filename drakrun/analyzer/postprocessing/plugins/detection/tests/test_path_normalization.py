"""Comprehensive tests for Windows path normalization."""

import pytest
from drakrun.analyzer.postprocessing.plugins.detection.path_utils import (
    looks_like_windows_path,
    normalize_windows_path,
    normalize_paths_recursive,
    normalize_if_path,
)


class TestPathDetection:
    """Test heuristic path detection."""

    def test_detects_drive_letter_paths(self):
        """Should detect paths starting with drive letter."""
        assert looks_like_windows_path("C:\\Windows\\System32\\file.dll")
        assert looks_like_windows_path("D:\\Program Files\\app.exe")

    def test_detects_device_prefix_paths(self):
        """Should detect paths with \\??\\ prefix."""
        assert looks_like_windows_path("\\??\\C:\\Windows\\System32\\file.dll")
        assert looks_like_windows_path("\\??\\D:\\Program Files\\app.exe")

    def test_detects_nt_device_paths(self):
        """Should detect NT device paths."""
        assert looks_like_windows_path("\\Device\\HarddiskVolume3\\Windows\\System32\\file.dll")

    def test_detects_relative_paths(self):
        """Should detect relative paths with backslashes."""
        assert looks_like_windows_path("\\Windows\\System32\\file.dll")
        assert looks_like_windows_path("\\Program Files\\app.exe")

    def test_detects_unc_paths(self):
        """Should detect UNC paths."""
        assert looks_like_windows_path("\\\\Server\\Share\\file.txt")
        assert looks_like_windows_path("\\\\192.168.1.1\\share\\file.exe")

    def test_detects_windows_components(self):
        """Should detect paths with Windows components."""
        assert looks_like_windows_path("some\\prefix\\\\Windows\\System32\\file.dll")
        assert looks_like_windows_path("C:\\Program Files\\Common Files\\app.exe")

    def test_rejects_non_paths(self):
        """Should NOT detect non-path strings."""
        assert not looks_like_windows_path("just regular text")
        assert not looks_like_windows_path("error: file not found")
        assert not looks_like_windows_path("1234567890")
        assert not looks_like_windows_path("file.exe")  # No path separator

    def test_rejects_linux_paths(self):
        """Should NOT detect Linux/Unix paths."""
        assert not looks_like_windows_path("/usr/bin/python")
        assert not looks_like_windows_path("/home/user/file.txt")


class TestPathNormalization:
    """Test path normalization for various formats."""

    def test_normal_dos_path_unchanged(self):
        """Already normalized paths should remain unchanged."""
        assert normalize_windows_path("C:\\Windows\\System32\\file.dll") == "C:\\Windows\\System32\\file.dll"

    def test_device_prefix_removed(self):
        """Should remove \\??\\ prefix."""
        assert normalize_windows_path("\\??\\C:\\Windows\\System32\\file.dll") == "C:\\Windows\\System32\\file.dll"
        assert normalize_windows_path("\\??\\D:\\Program Files\\app.exe") == "D:\\Program Files\\app.exe"

    def test_nt_device_path_converted(self):
        """Should convert NT device paths to drive letters."""
        # HarddiskVolume1 -> B (reserved partition, typically no drive letter)
        assert normalize_windows_path("\\Device\\HarddiskVolume1\\boot\\file.sys") == "B:\\boot\\file.sys"
        # HarddiskVolume2 -> C: (system drive)
        assert normalize_windows_path("\\Device\\HarddiskVolume2\\Windows\\System32\\file.dll") == "C:\\Windows\\System32\\file.dll"
        # HarddiskVolume3 -> D:
        assert normalize_windows_path("\\Device\\HarddiskVolume3\\Program Files\\app.exe") == "D:\\Program Files\\app.exe"

    def test_relative_path_converted(self):
        """Should convert relative paths to use system drive."""
        assert normalize_windows_path("\\Windows\\System32\\file.dll") == "C:\\Windows\\System32\\file.dll"
        assert normalize_windows_path("\\Program Files\\app.exe") == "C:\\Program Files\\app.exe"

    def test_escaped_backslashes_unescaped(self):
        """Should unescape double backslashes."""
        # In DRAKVUF logs, paths appear with double backslashes after JSON parsing
        # "C:\\\\Windows\\\\system32\\\\file.dll" -> "C:\\Windows\\system32\\file.dll"
        # The input string has 2 backslashes between components (escaped JSON)
        input_path = "C:\\\\Windows\\\\system32\\\\file.dll"
        expected = "C:\\Windows\\system32\\file.dll"
        result = normalize_windows_path(input_path)
        print(f"Input: {repr(input_path)}")
        print(f"Expected: {repr(expected)}")
        print(f"Result: {repr(result)}")
        assert result == expected

    def test_resource_string_preserved(self):
        """Should preserve resource string format with suffix."""
        result = normalize_windows_path("@C:\\Windows\\system32\\mycomput.dll,-400")
        assert result == "@C:\\Windows\\system32\\mycomput.dll,-400"
        assert result.startswith("@")  # Prefix preserved
        assert ",-400" in result  # Suffix preserved

    def test_empty_and_none_inputs(self):
        """Should handle empty and None inputs gracefully."""
        assert normalize_windows_path("") == ""
        assert normalize_windows_path(None) is None
        assert normalize_windows_path(123) == 123


class TestComplexNestedStructures:
    """Test normalization in complex nested structures like DRAKVUF logs."""

    def test_apimon_arguments_with_escaped_paths(self):
        """Test apimon Arguments with escaped backslashes."""
        raw = {
            "Arguments": {
                "Arg1": "C:\\\\Windows\\\\system32\\\\rsaenh.dll",
                "Arg2": "0x1234"
            },
            "Method": "NtCreateFile"
        }

        normalized = normalize_paths_recursive(raw)

        assert normalized["Arguments"]["Arg1"] == "C:\\Windows\\system32\\rsaenh.dll"
        assert normalized["Arguments"]["Arg2"] == "0x1234"  # Non-path unchanged

    def test_syscalls_objectattributes(self):
        """Test syscalls ObjectAttributes with device prefix."""
        raw = {
            "ObjectAttributes": "\\??\\C:\\Windows\\Servicing\\Packages\\Package.mum",
            "FileHandle": "\\Windows\\System32\\rpcss.dll"
        }

        normalized = normalize_paths_recursive(raw)

        assert normalized["ObjectAttributes"] == "C:\\Windows\\Servicing\\Packages\\Package.mum"
        assert normalized["FileHandle"] == "C:\\Windows\\System32\\rpcss.dll"

    def test_deeply_nested_structure(self):
        """Test normalization in deeply nested structures."""
        raw = {
            "Level1": {
                "Level2": {
                    "FileName": "\\Windows\\System32\\kernel32.dll",
                    "NonPath": "keep this as is"
                }
            }
        }

        normalized = normalize_paths_recursive(raw)

        assert normalized["Level1"]["Level2"]["FileName"] == "C:\\Windows\\System32\\kernel32.dll"
        assert normalized["Level1"]["Level2"]["NonPath"] == "keep this as is"

    def test_list_of_paths(self):
        """Test normalization in lists."""
        raw = {
            "Files": [
                "\\Windows\\System32\\file1.dll",
                "\\Windows\\System32\\file2.dll",
                "not a path"
            ]
        }

        normalized = normalize_paths_recursive(raw)

        assert normalized["Files"][0] == "C:\\Windows\\System32\\file1.dll"
        assert normalized["Files"][1] == "C:\\Windows\\System32\\file2.dll"
        assert normalized["Files"][2] == "not a path"  # Non-path unchanged

    def test_mixed_content_preservation(self):
        """Test that non-path content is preserved."""
        raw = {
            "SomeField": "Just regular text",
            "FileName": "\\Windows\\System32\\file.dll",
            "Number": 12345,
            "Bool": True
        }

        normalized = normalize_paths_recursive(raw)

        assert normalized["SomeField"] == "Just regular text"
        assert normalized["FileName"] == "C:\\Windows\\System32\\file.dll"
        assert normalized["Number"] == 12345
        assert normalized["Bool"] is True


class TestFalsePositivePrevention:
    """Test that the false positive examples are now handled correctly."""

    def test_edputil_dll_system_location(self):
        """Test that edputil.dll from System32 is normalized correctly."""
        # Input: Relative path as it appears in DRAKVUF logs
        path = "\\Windows\\System32\\edputil.dll"
        normalized = normalize_windows_path(path)

        # Should be normalized to match Sigma exclusions
        assert normalized == "C:\\Windows\\System32\\edputil.dll"
        # Now matches: C:\\Windows\\System32\\*

    def test_svchost_wmi_module(self):
        """Test that svchost.exe path is normalized correctly."""
        # Input: Relative path
        path = "\\Windows\\System32\\svchost.exe"
        normalized = normalize_windows_path(path)

        # Should match Sigma exclusion for C:\\Windows\\System32\\*
        assert normalized == "C:\\Windows\\System32\\svchost.exe"

    def test_lsass_credentials_access(self):
        """Test that lsass.exe NT device path is normalized."""
        # Input: NT device path from DRAKVUF logs
        path = "\\Device\\HarddiskVolume2\\Windows\\System32\\lsass.exe"
        normalized = normalize_windows_path(path)

        # Should match Sigma exclusion for C:\\Windows\\system32\\*
        assert normalized == "C:\\Windows\\System32\\lsass.exe"

    def test_officeclicktorun_on_c_drive(self):
        """Test that OfficeClickToRun on HarddiskVolume2 maps to C: drive."""
        # This is the real case from the user's detections.json
        # Office installed on HarddiskVolume2 should be normalized to C:
        nt_path = "\\Device\\HarddiskVolume2\\Program Files\\Common Files\\microsoft shared\\ClickToRun\\Updates\\16.0.19127.20302\\OfficeClickToRun.exe"
        normalized = normalize_windows_path(nt_path)

        # Should normalize to C: to match Sigma rule assumptions
        assert normalized == "C:\\Program Files\\Common Files\\microsoft shared\\ClickToRun\\Updates\\16.0.19127.20302\\OfficeClickToRun.exe"

        # Verify it will match Sigma exclusions like 'C:\\Program Files\\'
        assert normalized.startswith("C:\\Program Files\\")

    def test_complex_nested_case(self):
        """Test the complex nested case from syscalls logs."""
        raw = {
            "ObjectAttributes": "\\??\\C:\\Windows\\Servicing\\Packages\\Microsoft-OneCore-DirectX-Database-FOD-Package~31bf3856ad364e35~amd64~~10.0.19041.5198.mum",
            "FileHandle": "\\Windows\\System32\\rpcss.dll"
        }

        normalized = normalize_paths_recursive(raw)

        # Both paths should be normalized
        assert "C:\\Windows\\Servicing\\Packages\\" in normalized["ObjectAttributes"]
        assert normalized["FileHandle"] == "C:\\Windows\\System32\\rpcss.dll"

        # Test with NT device path mapping (HarddiskVolume2 -> C:)
        raw_nt = {
            "ObjectAttributes": "\\Device\\HarddiskVolume2\\Windows\\Servicing\\Packages\\Package.mum"
        }
        normalized_nt = normalize_paths_recursive(raw_nt)
        assert normalized_nt["ObjectAttributes"] == "C:\\Windows\\Servicing\\Packages\\Package.mum"


class TestEdgeCases:
    """Test edge cases and boundary conditions."""

    def test_only_drive_letter(self):
        """Test string that's just a drive letter."""
        assert not looks_like_windows_path("C:")
        assert normalize_windows_path("C:") == "C:"

    def test_unc_with_ip(self):
        """Test UNC path with IP address."""
        assert looks_like_windows_path("\\\\192.168.1.1\\share\\file.exe")
        assert normalize_windows_path("\\\\192.168.1.1\\share\\file.exe") == "\\\\192.168.1.1\\share\\file.exe"

    def test_very_long_paths(self):
        """Test very long Windows paths."""
        long_path = "\\Windows\\System32\\" + "a" * 200 + ".dll"
        assert looks_like_windows_path(long_path)
        assert normalize_windows_path(long_path) == "C:\\Windows\\System32\\" + "a" * 200 + ".dll"

    def test_special_characters_in_paths(self):
        """Test paths with special characters."""
        # Paths with spaces, dashes, underscores, dots
        assert looks_like_windows_path("C:\\Program Files (x86)\\app-name_v1.0\\file.dll")
        assert normalize_windows_path("C:\\Program Files (x86)\\app-name_v1.0\\file.dll") == "C:\\Program Files (x86)\\app-name_v1.0\\file.dll"

    def test_case_preservation(self):
        """Test that path case is preserved."""
        assert normalize_windows_path("C:\\Windows\\System32\\File.DLL") == "C:\\Windows\\System32\\File.DLL"
        assert normalize_windows_path("c:\\windows\\system32\\file.dll") == "c:\\windows\\system32\\file.dll"
