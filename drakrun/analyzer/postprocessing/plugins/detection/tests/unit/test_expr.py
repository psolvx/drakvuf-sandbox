"""Test complex expression evaluation edge cases and subtle bugs."""

import pytest

from ...expr import f, FieldCondition, AndCondition, OrCondition, NotCondition
from ...models import Call, ProcessCreationEvent, PowerShellScriptEvent


class TestComplexExpressionEvaluation:
    """Test complex condition combinations that can have subtle bugs."""

    def test_nested_and_or_precedence(self):
        condition = (f.method == "A") & (f.method == "B") | (f.method == "C")
        nnf = condition.to_nnf()

        assert isinstance(nnf, OrCondition)
        assert len(nnf.args) == 2

        and_cond = next((arg for arg in nnf.args if isinstance(arg, AndCondition)), None)
        assert and_cond is not None
        assert len(and_cond.args) == 2
        assert {arg.value for arg in and_cond.args} == {"A", "B"}

        field_c = next((arg for arg in nnf.args if isinstance(arg, FieldCondition)), None)
        assert field_c is not None
        assert field_c.value == "C"

        eventA = Call(evtid=1, timestamp="test", pid=1, process_name="test.exe", method="A", seqid=0, caused_by=[])
        eventB = Call(evtid=2, timestamp="test", pid=1, process_name="test.exe", method="B", seqid=0, caused_by=[])
        eventC = Call(evtid=3, timestamp="test", pid=1, process_name="test.exe", method="C", seqid=0, caused_by=[])

        assert not nnf.evaluate(eventA)
        assert not nnf.evaluate(eventB)
        assert nnf.evaluate(eventC)

    def test_negation_distribution(self):
        condition = ~((f.method == "A") & (f.method == "B"))
        nnf = condition.to_nnf()

        assert isinstance(nnf, OrCondition)
        assert len(nnf.args) == 2
        assert all(isinstance(arg, NotCondition) for arg in nnf.args)
        assert all(isinstance(arg.args[0], FieldCondition) for arg in nnf.args)
        assert {arg.args[0].value for arg in nnf.args} == {"A", "B"}

        event = Call(evtid=1, timestamp="test", pid=1, process_name="test.exe", method="C", seqid=0, caused_by=[])
        assert nnf.evaluate(event)

        event2 = Call(evtid=2, timestamp="test", pid=1, process_name="test.exe", method="A", seqid=0, caused_by=[])
        assert nnf.evaluate(event2)

    def test_complex_nested_conditions(self):
        condition = ((f.method == "A") | (f.method == "B")) & ~(f.method == "C") | (f.method == "D") & (f.method == "E")
        nnf = condition.to_nnf()

        assert isinstance(nnf, OrCondition)

        event1 = Call(evtid=1, timestamp="test", pid=1, process_name="test.exe", method="A", seqid=0, caused_by=[])
        assert nnf.evaluate(event1)

        event2 = Call(evtid=2, timestamp="test", pid=1, process_name="test.exe", method="C", seqid=0, caused_by=[])
        assert not nnf.evaluate(event2)

        event3 = Call(evtid=3, timestamp="test", pid=1, process_name="test.exe", method="D", seqid=0, caused_by=[])
        assert not nnf.evaluate(event3)

    def test_regex_case_sensitivity_edge_cases(self):
        test_cases = [
            (r"WriteProcessMemory", "WriteProcessMemory.exe", True),
            (r".*\.exe$", "test.exe", True),
            (r".*\.exe$", "testdll", False),
            (r"test\[0\]", "test[0]", True),
            (r"test\[0\]", "test0", False),
            (r"mal.*ware", "malXXXware", True),
            (r"mal.*ware", "malware", True),
        ]

        for pattern, text, expected in test_cases:
            condition = f.command_line.ire(pattern)
            event = ProcessCreationEvent(
                evtid=1, timestamp="test", pid=1,
                process_name="test.exe", command_line=text,
                seqid=0, caused_by=[]
            )

            result = condition.evaluate(event)
            assert result == expected

    def test_none_value_handling(self):
        condition1 = f.target_pid == None  # noqa: E711

        event1 = Call(
            evtid=1, timestamp="test", pid=1,
            process_name="test.exe", method="test",
            target_pid=None, seqid=0, caused_by=[]
        )
        assert condition1.evaluate(event1)

        event2 = Call(
            evtid=2, timestamp="test", pid=1,
            process_name="test.exe", method="test",
            target_pid=1234, seqid=0, caused_by=[]
        )
        assert not condition1.evaluate(event2)

        condition2 = f.target_pid != None  # noqa: E711

        assert not condition2.evaluate(event1)
        assert condition2.evaluate(event2)

    def test_nested_field_access_edge_cases(self):
        condition = f.args.StartRoutine == 0x1000

        event1 = Call(
            evtid=1, timestamp="test", pid=1,
            process_name="test.exe", method="test",
            seqid=0, caused_by=[]
        )
        assert not condition.evaluate(event1)

        event2 = Call(
            evtid=2, timestamp="test", pid=1,
            process_name="test.exe", method="test",
            args={"StartRoutine": None},
            seqid=0, caused_by=[]
        )
        assert not condition.evaluate(event2)

        event3 = Call(
            evtid=3, timestamp="test", pid=1,
            process_name="test.exe", method="test",
            args={"StartRoutine": 0x1000},
            seqid=0, caused_by=[]
        )
        assert condition.evaluate(event3)

        event4 = Call(
            evtid=4, timestamp="test", pid=1,
            process_name="test.exe", method="test",
            args={"StartRoutine": 0x2000},
            seqid=0, caused_by=[]
        )
        assert not condition.evaluate(event4)

    def test_deeply_nested_field_access(self):
        condition = f.args.dereferenced.StartRoutine.name == "test"

        event = Call(
            evtid=1, timestamp="test", pid=1,
            process_name="test.exe", method="test",
            args={
                "StartRoutine": 0x1000,
                "dereferenced": {
                    "StartRoutine": {
                        "name": "test"
                    }
                }
            },
            seqid=0, caused_by=[]
        )
        assert condition.evaluate(event)

    def test_multiple_operators_on_same_field(self):
        condition = (f.method == "A") | (f.method == "B") | (f.method == "C")

        assert isinstance(condition, OrCondition)
        assert len(condition.args) == 2

        or_cond = next((arg for arg in condition.args if isinstance(arg, OrCondition)), None)
        assert or_cond is not None
        assert len(or_cond.args) == 2
        assert {arg.value for arg in or_cond.args} == {"A", "B"}

        field_c = next((arg for arg in condition.args if isinstance(arg, FieldCondition)), None)
        assert field_c is not None
        assert field_c.value == "C"

        for method in ["A", "B", "C"]:
            event = Call(evtid=1, timestamp="test", pid=1, process_name="test.exe", method=method, seqid=0, caused_by=[])
            assert condition.evaluate(event)

        event = Call(evtid=2, timestamp="test", pid=1, process_name="test.exe", method="D", seqid=0, caused_by=[])
        assert not condition.evaluate(event)

    def test_very_long_regex_patterns(self):
        long_pattern = "a" * 1000 + "test"
        condition = f.script_content.ire(long_pattern)

        assert isinstance(condition, FieldCondition)
        assert condition.op == "ire"
        assert condition._pattern_id is not None
        assert condition.value == long_pattern

        event = PowerShellScriptEvent(
            evtid=1, timestamp="test", pid=1,
            process_name="test.exe",
            script_content="a" * 1000 + "test",
            seqid=0, caused_by=[]
        )

        result = condition.evaluate(event)
        assert result

    def test_special_regex_metacharacters(self):
        special_patterns = [
            (r"test\.exe", "test.exe", True),
            (r"test\.exe", "testXexe", False),
            (r"test\d+\.exe", "test123.exe", True),
            (r"test\d+\.exe", "test.exe", False),
            (r"test\[.*\]", "test[abc]", True),
            (r"test\(.*\)", "test(abc)", True),
            (r"test\{.*\}", "test{abc}", True),
        ]

        for pattern, text, expected in special_patterns:
            condition = f.command_line.ire(pattern)
            event = ProcessCreationEvent(
                evtid=1, timestamp="test", pid=1,
                process_name="test.exe", command_line=text,
                seqid=0, caused_by=[]
            )

            result = condition.evaluate(event)
            assert result == expected
