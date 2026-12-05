import dbm
import os

from snmpsim import confdir
from snmpsim.record.search.database import RecordIndex
from snmpsim.record.snmprec import SnmprecRecord


def test_index_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setattr(confdir, "cache", str(tmp_path))
    data = tmp_path / "a.snmprec"
    data.write_text(
        "".join("1.3.6.1.2.1.1.%d.0|2|%d\n" % (i, i) for i in range(1, 300))
    )
    os.utime(data, (1, 1))

    index = RecordIndex(str(data), SnmprecRecord()).create()
    index.open()
    try:
        assert index.lookup("1.3.6.1.2.1.1.5.0").split(b",")[1:] == [b"0", b"-1"]
        assert index.lookup("last")
    finally:
        index.close()

    assert dbm.whichdb(index._db_file)

    # unchanged data file: the existing index is recognised, not rebuilt
    # (some backends spread an index over several files, so look at all of them)
    def snapshot():
        return {f.name: f.stat().st_mtime_ns for f in tmp_path.iterdir()}

    before = snapshot()
    RecordIndex(str(data), SnmprecRecord()).create()
    assert snapshot() == before
