"""Test Hyperscan matcher edge cases and error conditions."""

import pytest
from unittest.mock import Mock

from ...matcher import MultiPatternMatcher, IndexHint


class TestHyperscanEdgeCases:
    """Test hyperscan matcher with edge cases and error conditions."""

    def test_pattern_id_collision_reuse(self):
        """Test that pattern ID collisions are handled by reusing existing pattern_id."""
        matcher = MultiPatternMatcher()

        # Create a mock condition
        condition = Mock()

        # Register pattern with specific ID
        matcher.register_pattern_id("pattern1", 10, condition)

        # Try to register different pattern with same ID - should reuse existing ID
        result = matcher.register_pattern_id("pattern2", 10, condition)
        assert result is None  # Returns None when pattern_id is taken

        # Both patterns should be registered (pattern2 reuses pattern1's ID)
        assert "pattern1" in matcher._patterns
        assert matcher._patterns["pattern1"] == 10
        # pattern2 should NOT be registered separately (it reuses pattern1's ID)
        assert "pattern2" not in matcher._patterns

    def test_pattern_already_registered_skipped(self):
        """Test that re-registering same pattern is skipped."""
        matcher = MultiPatternMatcher()

        condition1 = Mock()
        condition2 = Mock()

        # Register pattern
        pattern_id = matcher.register_pattern_id("pattern1", 10, condition1)
        assert pattern_id is None  # Returns None when pattern already exists

        # Pattern should still be registered
        assert "pattern1" in matcher._patterns
        assert matcher._patterns["pattern1"] == 10

        # Try to register same pattern again - should be skipped
        result = matcher.register_pattern_id("pattern1", 20, condition2)
        assert result is None  # Should return None without error

        # Original ID should be preserved
        assert matcher._patterns["pattern1"] == 10

    def test_atomic_callback_registration(self):
        """Test atomic pattern and callback registration."""
        matcher = MultiPatternMatcher()

        condition = Mock()
        callback1 = Mock()
        callback2 = Mock()

        # First registration creates pattern
        pattern_id = matcher.register_pattern_with_callback("pattern1", callback1, condition)
        assert pattern_id == 0
        assert len(matcher.get_callbacks_for_pattern(0)) == 1

        # Same pattern gets same ID, adds second callback
        pattern_id2 = matcher.register_pattern_with_callback("pattern1", callback2, condition)
        assert pattern_id2 == 0  # Same ID
        assert len(matcher.get_callbacks_for_pattern(0)) == 2  # Two callbacks

    def test_unicode_and_encoding_handling(self):
        """Test that unicode and encoding issues are handled gracefully."""
        matcher = MultiPatternMatcher()

        condition = Mock()

        # Add patterns with unicode
        matcher.add_pattern("тест", condition)  # Russian text
        matcher.add_pattern("test", condition)

        # Build database - should handle unicode
        matcher._build_hyperscan()

        # Test matching with unicode text
        matches = matcher.match("тест")
        assert len(matches) > 0, "Unicode pattern should match"

        # Test matching with ascii text
        matches = matcher.match("testing")
        assert len(matches) > 0, "ASCII pattern should match"

    def test_overlapping_patterns(self):
        """Test matching with overlapping patterns."""
        matcher = MultiPatternMatcher()

        condition = Mock()

        # Add overlapping patterns
        matcher.add_pattern("test", condition)
        matcher.add_pattern("testing", condition)
        matcher.add_pattern("test123", condition)

        matcher._build_hyperscan()

        # Text "testing" matches "test" and "testing" but not "test123"
        matches = matcher.match("testing")
        assert len(matches) == 2, f"Expected 2 patterns to match 'testing', got {len(matches)}"

    def test_special_regex_characters(self):
        """Test patterns with special regex characters."""
        matcher = MultiPatternMatcher()

        condition = Mock()

        # Patterns with special regex characters (already in regex format)
        special_patterns = [
            r"test.*exe",
            r"mal\.exe",
            r"test\[0\]",
            r"test\{3\}",
        ]

        for pattern in special_patterns:
            matcher.add_pattern(pattern, condition)

        # Build should succeed
        matcher._build_hyperscan()

        # Test that patterns work correctly
        matches = matcher.match("test123exe")
        assert 0 in matches, "Pattern 'test.*exe' should match 'test123exe'"

        matches = matcher.match("mal.exe")
        assert 1 in matches, "Pattern 'mal\.exe' should match 'mal.exe'"

        matches = matcher.match("test[0]")
        assert 2 in matches, "Pattern 'test\\[0\\]' should match 'test[0]'"

    def test_empty_pattern_handling(self):
        """Test that empty patterns are rejected."""
        matcher = MultiPatternMatcher()

        condition = Mock()

        # Adding empty pattern should raise ValueError
        with pytest.raises(ValueError, match="Cannot add empty pattern"):
            matcher.add_pattern("", condition)

    def test_very_long_patterns(self):
        """Test handling of very long patterns."""
        matcher = MultiPatternMatcher()

        condition = Mock()

        # Create a very long pattern
        long_pattern = "a" * 10000 + "test"

        matcher.add_pattern(long_pattern, condition)

        # Should build without error
        matcher._build_hyperscan()

        # Test matching
        text = "a" * 10000 + "test"
        matches = matcher.match(text)
        assert len(matches) > 0, "Long pattern should match"

    def test_index_hint_dataclass(self):
        """Test IndexHint dataclass type safety."""
        # Test exact match hint
        hint = IndexHint("method", "exact", value="NtCreateThreadEx")
        assert hint.field_name == "method"
        assert hint.type == "exact"
        assert hint.value == "NtCreateThreadEx"
        assert hint.pattern_id is None

        # Test regex hint
        hint = IndexHint("script_content", "regex", pattern_id=0)
        assert hint.field_name == "script_content"
        assert hint.type == "regex"
        assert hint.pattern_id == 0
        assert hint.value is None

    def test_pattern_id_sequence(self):
        """Test that pattern IDs are assigned sequentially."""
        matcher = MultiPatternMatcher()

        condition = Mock()

        # Add patterns and verify ID sequence
        id1 = matcher.add_pattern("pattern1", condition)
        assert id1 == 0

        id2 = matcher.add_pattern("pattern2", condition)
        assert id2 == 1

        id3 = matcher.add_pattern("pattern3", condition)
        assert id3 == 2

        # Verify _next_id is updated
        assert matcher._next_id == 3

    def test_fallback_to_standard_regex(self):
        """Test fallback to standard regex when Hyperscan fails."""
        matcher = MultiPatternMatcher()

        condition = Mock()

        # Add pattern
        pattern = "test"
        pattern_id = matcher.add_pattern(pattern, condition)

        # Force Hyperscan to fail by corrupting the database
        matcher._hs_db = "invalid"
        matcher._db_built = False

        # Should fall back to standard regex
        matches = matcher.match("testing")

        # Should still match using fallback
        assert pattern_id in matches, "Fallback regex should still match"

    def test_multiple_patterns_same_text(self):
        """Test that multiple patterns can match the same text."""
        matcher = MultiPatternMatcher()

        condition = Mock()

        # Add patterns that all match "test123"
        matcher.add_pattern(r"test\d+", condition)
        matcher.add_pattern(r"test.*", condition)
        matcher.add_pattern(r"test123", condition)

        matcher._build_hyperscan()

        # All should match
        matches = matcher.match("test123")
        assert len(matches) == 3, "All three patterns should match"

    def test_case_insensitive_matching(self):
        """Test case-insensitive pattern matching."""
        matcher = MultiPatternMatcher()

        condition = Mock()

        # Add pattern
        matcher.add_pattern("test", condition)

        matcher._build_hyperscan()

        # Should match different cases
        test_cases = [
            ("test", True),
            ("TEST", True),
            ("TeSt", True),
            ("tEsT", True),
            ("tost", False),
        ]

        for text, should_match in test_cases:
            matches = matcher.match(text)
            result = 0 in matches
            assert result == should_match, f"Pattern 'test' matching '{text}': expected {should_match}, got {result}"

    def test_pattern_rebuild_after_new_pattern(self):
        """Test that database is rebuilt when new patterns are added."""
        matcher = MultiPatternMatcher()

        condition = Mock()

        # Add first pattern and build
        matcher.add_pattern("pattern1", condition)
        matcher._build_hyperscan()
        assert matcher._db_built is True

        # Add new pattern - should mark database as needing rebuild
        matcher.add_pattern("pattern2", condition)
        assert matcher._db_built is False

        # Rebuild
        matcher._build_hyperscan()
        assert matcher._db_built is True

        # Both patterns should work
        matches = matcher.match("pattern1")
        assert 0 in matches

        matches = matcher.match("pattern2")
        assert 1 in matches

