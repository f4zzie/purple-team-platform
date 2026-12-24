"""Hand-computed truth cases. Every expectation below follows from the Sigma specification."""

from __future__ import annotations

import pytest

from engine.sigma import SigmaRule, explain, failures, matches, positive_hits, score
from engine.sigma.strings import Special, parse_string
from tests.support.factories import event, rule


def hit(detection: str, fields: dict[str, object], **kw: object) -> bool:
    compiled = rule(detection)
    target = event(fields, **kw)
    result = matches(compiled, target)
    # Matching and explaining are separate code paths and must never disagree.
    assert explain(compiled, target).matched is result
    return result


def one(key: str, value: str) -> str:
    return f"selection:\n  {key}: {value}\ncondition: selection"


@pytest.mark.parametrize(
    ("text", "parts"),
    [
        (r"C:\Windows", (r"C:\Windows",)),
        (r"\*", ("*",)),
        (r"\\*", ("\\", Special.MULTI)),
        (r"\\\*", (r"\*",)),
        (r"\\\\*", ("\\\\", Special.MULTI)),
        (r"a?b", ("a", Special.SINGLE, "b")),
        (r"a\?b", ("a?b",)),
        ("tail\\", ("tail\\",)),
        (r"\\host\share", (r"\host\share",)),
        (r"\\\\host", (r"\\host",)),
        ("**", (Special.MULTI, Special.MULTI)),
        ("", ()),
    ],
)
def test_escaping(text: str, parts: tuple[object, ...]) -> None:
    assert parse_string(text) == parts


@pytest.mark.parametrize(
    ("key", "value", "actual", "expected"),
    [
        # Plain values compare the whole field, without case.
        ("Image", "cmd.exe", "CMD.EXE", True),
        ("Image", "cmd.exe", "c:\\cmd.exe", False),
        ("Image", "'*\\cmd.exe'", "C:\\Windows\\cmd.exe", True),
        ("Image", "'c?d.exe'", "cmd.exe", True),
        ("Image", "'c?d.exe'", "cd.exe", False),
        ("Image", "'a*c*e'", "a--c--e", True),
        ("Image", "'a*c*e'", "a--e--c", False),
        ("Image", "'*'", "", True),
        ("Image", "''", "", True),
        ("Image", "''", "x", False),
        ("Image", "'a*b'", "a\nb", True),
        # A regular expression metacharacter in a wildcard value is literal.
        ("Image", "'a.c?'", "abcd", False),
        ("Image", "'a.c?'", "a.cd", True),
        ("CommandLine|contains", "' -enc '", "powershell -ENC abc", True),
        ("CommandLine|contains", "'100%'", "100% sure", True),
        ("CommandLine|contains", "'a*z'", "xxabczyy", True),
        ("CommandLine|startswith", "'net'", "NET user", True),
        ("CommandLine|startswith", "'net'", "dotnet", False),
        ("CommandLine|endswith", "'.dll'", "x.DLL", True),
        ("CommandLine|endswith", "'.dll'", "x.dll,Run", False),
        ("CommandLine|contains|cased", "'Net'", "dotNet", True),
        ("CommandLine|contains|cased", "'Net'", "dotnet", False),
        ("CommandLine|cased", "'A*'", "abc", False),
        # Lists are OR, |all is AND.
        ("CommandLine|contains", "[foo, bar]", "a bar", True),
        ("CommandLine|contains|all", "[foo, bar]", "a bar", False),
        ("CommandLine|contains|all", "[foo, bar]", "bar foo", True),
        # Regular expressions: unanchored and case-sensitive, flags on request.
        ("CommandLine|re", "'e[nc]{2}\\s'", "powershell -enc x", True),
        ("CommandLine|re", "'ENC'", "powershell -enc x", False),
        ("CommandLine|re|i", "'ENC'", "powershell -enc x", True),
        ("CommandLine|re", "'a.b'", "a\nb", False),
        ("CommandLine|re|s", "'a.b'", "a\nb", True),
        ("CommandLine|re", "'^b'", "a\nb", False),
        ("CommandLine|re|m", "'^b'", "a\nb", True),
        # windash accepts every dash form, in front of an option only.
        ("CommandLine|contains|windash", "' -f '", "x /F y", True),
        ("CommandLine|contains|windash", "' /f '", "x -f y", True),
        ("CommandLine|contains|windash", "' -f '", "x \u2013f y", True),
        ("CommandLine|contains|windash", "' -f '", "x \u2015f y", True),
        ("CommandLine|contains|windash", "' -f '", "x f y", False),
        ("CommandLine|contains|windash", "'user-name'", "user/name", False),
        # base64 of 'whoami' and the wide variant.
        ("CommandLine|base64", "whoami", "d2hvYW1p", True),
        ("CommandLine|base64|contains", "whoami", "-e d2hvYW1p==", True),
        ("CommandLine|wide|base64offset|contains", "whoami", "xx dwBoAG8AYQBtAGkA", True),
        ("CommandLine|utf16le|base64|contains", "whoami", "xx dwBoAG8AYQBtAGkA", True),
        # Numbers.
        ("EventID", "4688", 4688, True),
        ("EventID", "4688", "4688", True),
        ("EventID", "4688", "46880", False),
        ("EventID", "'4688'", 4688, True),
        ("Port|gt", "1000", "1001", True),
        ("Port|gt", "1000", 1000, False),
        ("Port|gte", "1000", 1000, True),
        ("Port|lt", "5", "10", False),
        ("Port|lte", "10", "10", True),
        ("Port|lt", "5", "none", False),
        # Booleans.
        ("Initiated", "true", "True", True),
        ("Initiated", "true", True, True),
        ("Initiated", "'true'", True, True),
        ("Initiated", "false", "true", False),
        # Networks.
        ("Ip|cidr", "10.0.0.0/8", "10.200.1.1", True),
        ("Ip|cidr", "10.0.0.0/8", "11.0.0.1", False),
        ("Ip|cidr", "10.0.0.0/8", "::ffff:10.1.1.1", True),
        ("Ip|cidr", "'fe80::/10'", "fe80::1%12", True),
        ("Ip|cidr", "'fe80::/10'", "10.0.0.1", False),
        ("Ip|cidr", "10.0.0.0/8", "not an address", False),
        ("Ip|cidr", "[10.0.0.0/8, 192.168.0.0/16]", "192.168.7.7", True),
        # neq.
        ("Image|neq", "a.exe", "b.exe", True),
        ("Image|neq", "a.exe", "A.EXE", False),
        ("Image|contains|neq", "[a, b]", "xbx", False),
        # A field with several values matches when one of them does.
        ("Data", "beta", ["alpha", "beta"], True),
        ("Data|contains|all", "[al, be]", ["alpha", "beta"], True),
        ("Data", "gamma", ["alpha", "beta"], False),
    ],
)
def test_single_items(key: str, value: str, actual: object, expected: bool) -> None:
    assert hit(one(key, value), {key.split("|")[0]: actual}) is expected


def test_every_base64_offset_is_found() -> None:
    import base64

    for prefix in ("", "a", "ab", "abc", "abcd"):
        for suffix in ("", "x", "xy"):
            encoded = base64.b64encode(f"{prefix}evil string{suffix}".encode()).decode()
            assert hit(one("CommandLine|base64offset|contains", "evil string"), {"CommandLine": encoded}), (
                prefix,
                suffix,
            )


@pytest.mark.parametrize(
    ("value", "fields", "expected"),
    [
        ("null", {}, True),
        ("null", {"User": None}, True),
        ("null", {"User": ""}, False),
        ("null", {"User": "x"}, False),
        ("''", {}, False),
        ("[null, '']", {"User": ""}, True),
        ("[null, 'x']", {}, True),
    ],
)
def test_null_and_empty_are_different(value: str, fields: dict[str, object], expected: bool) -> None:
    assert hit(one("User", value), fields) is expected


def test_exists() -> None:
    assert hit(one("User|exists", "true"), {"User": "x"})
    assert not hit(one("User|exists", "true"), {})
    assert hit(one("User|exists", "false"), {})


def test_a_missing_field_does_not_match_but_its_negation_does() -> None:
    assert not hit(one("Nope", "x"), {"User": "x"})
    detection = "selection:\n  User: x\nfilter:\n  Nope: y\ncondition: selection and not filter"
    assert hit(detection, {"User": "x"})


def test_fieldref() -> None:
    assert hit(one("SubjectUser|fieldref", "TargetUser"), {"SubjectUser": "Bob", "TargetUser": "bob"})
    assert not hit(one("SubjectUser|fieldref", "TargetUser"), {"SubjectUser": "bob", "TargetUser": "eve"})
    assert not hit(one("SubjectUser|fieldref", "TargetUser"), {"SubjectUser": "bob"})
    assert hit(one("Path|fieldref|startswith", "Dir"), {"Path": "C:\\a\\b", "Dir": "c:\\a"})


def test_selection_shapes() -> None:
    map_is_and = "selection:\n  A: 1\n  B: 2\ncondition: selection"
    assert hit(map_is_and, {"A": 1, "B": 2})
    assert not hit(map_is_and, {"A": 1, "B": 3})
    list_is_or = "selection:\n  - A: 1\n  - B: 2\ncondition: selection"
    assert hit(list_is_or, {"A": 9, "B": 2})
    assert not hit(list_is_or, {"A": 9, "B": 9})


def test_keywords_search_every_field_as_substring() -> None:
    detection = "keywords:\n  - mimikatz\n  - 'sekurlsa*passwords'\ncondition: keywords"
    assert hit(detection, {"CommandLine": "C:\\x\\MIMIKATZ.exe"})
    assert hit(detection, {"Data": {"nested": ["sekurlsa::logonpasswords"]}})
    assert not hit(detection, {"CommandLine": "benign"})
    everything = "keywords:\n  '|all':\n    - alpha\n    - beta\ncondition: keywords"
    assert hit(everything, {"A": "xalphax", "B": "beta"})
    assert not hit(everything, {"A": "alpha"})


FOUR = "a1:\n  F: 1\na2:\n  G: 1\nb:\n  H: 1\n_hidden:\n  I: 1\n"


@pytest.mark.parametrize(
    ("condition", "fields", "expected"),
    [
        ("a1 or a2 and b", "F", True),  # and binds tighter than or
        ("(a1 or a2) and b", "F", False),
        ("not a1 or b", "FH", True),
        ("not (a1 or b)", "F", False),
        ("not a1 and b", "H", True),
        ("not not a1", "F", True),
        ("1 of a*", "G", True),
        ("1 of a*", "H", False),
        ("any of a*", "G", True),
        ("all of a*", "F", False),
        ("all of a*", "FG", True),
        ("1 of them", "I", False),  # names with a leading underscore are not part of 'them'
        ("1 of _*", "I", True),
        ("all of them", "FGH", True),
        ("not 1 of a*", "H", True),
        ("b and not all of a*", "FH", True),
        ("_hidden", "I", True),
    ],
)
def test_conditions(condition: str, fields: str, expected: bool) -> None:
    assert hit(FOUR + f"condition: {condition}", dict.fromkeys(fields, 1)) is expected


def test_a_list_of_conditions_is_any_of_them() -> None:
    detection = "a:\n  F: 1\nb:\n  G: 1\ncondition:\n  - a\n  - b"
    assert hit(detection, {"G": 1})
    assert not hit(detection, {})


def test_identifiers_may_start_with_operator_names() -> None:
    detection = "notepad:\n  F: 1\nor_this:\n  G: 1\ncondition: notepad and not or_this"
    assert hit(detection, {"F": 1})


def test_logsource_is_part_of_the_match() -> None:
    fields = {"Image": "x"}
    category = rule(one("Image", "x"))
    assert matches(category, event(fields))
    assert not matches(category, event(fields, product="linux"))
    assert not matches(category, event(fields, categories=("image_load",)))
    service = rule(one("Image", "x"), logsource="{product: windows, service: security}")
    assert not matches(service, event(fields))
    assert matches(service, event(fields, service="security", categories=()))


def test_security_4688_answers_to_sysmon_field_names() -> None:
    fields = {
        "NewProcessName": "C:\\cmd.exe",
        "ParentProcessName": "C:\\a.exe",
        "ProcessId": "0x10",
        "NewProcessId": "0x20",
    }
    security = {"service": "security"}
    assert hit(one("Image|endswith", "'\\cmd.exe'"), fields, **security)
    assert hit(one("ParentImage|endswith", "'\\a.exe'"), fields, **security)
    # Sysmon's ProcessId is the new process; in 4688 that field names the creator.
    assert hit(one("ProcessId", "32"), fields, **security)


def test_explanation_names_the_decisive_failure() -> None:
    detection = (
        "selection_img:\n  Image|endswith: '\\rundll32.exe'\nselection_cli:\n  CommandLine|contains: comsvcs\n"
        "filter:\n  User: SYSTEM\ncondition: all of selection_* and not filter"
    )
    compiled = rule(detection)
    renamed = event({"Image": "C:\\x.exe", "CommandLine": "x comsvcs.dll", "User": "bob"})
    tree = explain(compiled, renamed)
    assert not tree.matched
    assert positive_hits(tree) == 1
    assert score(tree) == pytest.approx(0.5)
    [failure] = failures(tree)
    assert (failure.selection, failure.field_name, failure.reason) == ("selection_img", "Image", "value_mismatch")
    assert failure.actual == "C:\\x.exe"

    [absent] = failures(explain(compiled, event({"Image": "\\rundll32.exe"})))
    assert (absent.field_name, absent.reason) == ("CommandLine", "field_absent")

    filtered = event({"Image": "C:\\rundll32.exe", "CommandLine": "comsvcs", "User": "SYSTEM"})
    [excluded] = failures(explain(compiled, filtered))
    assert (excluded.selection, excluded.reason, excluded.actual) == ("filter", "excluded_by_filter", "SYSTEM")


def test_or_failures_report_the_closest_alternative() -> None:
    detection = "a:\n  F: 1\n  G: 1\nb:\n  H: 1\n  I: 1\ncondition: 1 of them"
    [failure] = failures(explain(rule(detection), event({"H": 1, "I": 2})))
    assert (failure.selection, failure.field_name) == ("b", "I")


def test_lone_surrogates_do_not_crash_the_matcher() -> None:
    assert not hit(one("Image|re", "'x'"), {"Image": "\ud800"})
    assert not hit(one("Image", "'a*b*c'"), {"Image": "\ud800"})


def test_adversarial_regex_is_linear() -> None:
    import time

    started = time.perf_counter()
    assert not hit(one("Image|re", "'(a+)+$'"), {"Image": "a" * 50_000 + "b"})
    assert time.perf_counter() - started < 2


def test_deprecated_technique_ids_are_mapped() -> None:
    compiled: SigmaRule = rule(one("F", "1"), tags=("attack.t1562.001", "attack.t1059.001"))
    assert compiled.techniques == ("T1685", "T1059.001")
    assert any("T1562.001 was replaced by T1685" in w for w in compiled.warnings)
