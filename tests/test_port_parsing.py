import pytest

from pentestsuite.modules.port_scanner import parse_ports, TOP_PORTS


def test_parse_single_and_list():
    assert parse_ports("22") == [22]
    assert parse_ports("80,443,22") == [22, 80, 443]


def test_parse_range():
    assert parse_ports("8000-8003") == [8000, 8001, 8002, 8003]


def test_parse_range_reversed_is_normalized():
    assert parse_ports("8003-8000") == [8000, 8001, 8002, 8003]


def test_parse_dedupes_and_sorts():
    assert parse_ports("80,80,79-81") == [79, 80, 81]


def test_parse_ignores_blanks():
    assert parse_ports("22, ,80,") == [22, 80]


@pytest.mark.parametrize("bad", ["70000", "0", "-1-5", "abc"])
def test_parse_rejects_bad_input(bad):
    with pytest.raises(ValueError):
        parse_ports(bad)


def test_top_ports_are_valid():
    assert all(0 < p < 65536 for p in TOP_PORTS)
    assert len(TOP_PORTS) == len(set(TOP_PORTS))
