from snmpsim.record.snmprec import SnmprecRecord


def test_escaped_value_preserves_trailing_space():
    record = SnmprecRecord()

    oid, value = record.evaluate(
        b"1.3.6.1.2.1.3.1.1.3.3.1.85.209.202.32|64e|U\\xd1\\xca \n"
    )

    assert oid.prettyPrint() == "1.3.6.1.2.1.3.1.1.3.3.1.85.209.202.32"
    assert list(value) == [85, 209, 202, 32]


def test_trailing_space_is_still_ignored_for_unescaped_values():
    record = SnmprecRecord()

    for line, expected in (
        (b"1.3.6.1.2.1.1.1.0|4x|616263 \n", b"abc"),
        (b"1.3.6.1.2.1.1.1.0|64x|c0a80001 \r\n", bytes([192, 168, 0, 1])),
        (b"1.3.6.1.2.1.1.1.0|4|abc \n", b"abc"),
    ):
        _, value = record.evaluate(line)
        assert bytes(value) == expected

    _, value = record.evaluate(b"1.3.6.1.2.1.1.1.0|5| \n")
    assert not value.hasValue() or bytes(value) == b""
