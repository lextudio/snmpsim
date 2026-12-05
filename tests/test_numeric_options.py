import pathlib

import pytest

from snmpsim import error

SOURCE = pathlib.Path(__file__).parent.parent / "snmpsim/variation/numeric.py"


def _init(options):
    """Run the module the way the responder does: exec'd with injected globals."""
    namespace = {"moduleContext": {}, "recordContext": {}}
    exec(compile(SOURCE.read_text(), str(SOURCE), "exec"), namespace)
    namespace["init"](mode="recording", options=options)
    return namespace["moduleContext"]["settings"]


def test_recording_options_are_parsed():
    settings = _init("iterations:2,period:5,addon:one,addon:two,taglist:2-65")

    assert settings["iterations"] == 1
    assert settings["period"] == 5.0
    assert settings["addon"] == ["one", "two"]
    assert settings["taglist"] == "2-65"


def test_option_without_value_is_rejected():
    with pytest.raises(error.SnmpsimError, match="NAME:VALUE"):
        _init("iterations")
