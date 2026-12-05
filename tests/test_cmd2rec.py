import asyncio
import os
import sys
import threading
import time

import pytest

from snmpsim.commands.cmd2rec import main as cmd2rec_main
from snmpsim.commands.responder import main as responder_main

TIME_OUT = int(os.getenv("SNMPSIM_TEST_TIMEOUT", "15"))
PORT_NUMBER = 1618  # Using a unique port to avoid conflicts with other tests

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data", "agent")


V3_RESPONDER_ARGS = [
    "--v3-user=recorder",
    "--v3-auth-key=authkey123",
    "--v3-auth-proto=SHA",
]


@pytest.fixture(params=[[], V3_RESPONDER_ARGS], ids=["v2c", "v3"])
def run_app_in_background(request):
    original_argv = sys.argv
    # responders of earlier tests keep running, so every variant needs its own port
    port = PORT_NUMBER + (100 if request.param else 0)

    def target():
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        sys.argv = [
            "responder.py",
            f"--data-dir={DATA_DIR}",
            *request.param,
            f"--agent-udpv4-endpoint=127.0.0.1:{port}",
        ]
        try:
            responder_main()
        except KeyboardInterrupt:
            print("Application interrupted.")
        finally:
            print("Application stopped.")
            loop.close()

    app_thread = threading.Thread(target=target, daemon=True)
    app_thread.start()
    # Allow some time for the application to initialize and run
    time.sleep(1)
    yield port
    sys.argv = original_argv
    app_thread.join(timeout=TIME_OUT)


@pytest.mark.parametrize("mode", ["getnext", "getbulk"])
def test_recording_an_agent(
    run_app_in_background, request, monkeypatch, tmp_path, mode
):
    """Walking an agent produces a recording of everything it serves.

    pysnmp hands over one response per request and does not continue a walk
    on its own, so the recorder drives it; without that it used to write an
    empty file and hang forever.
    """
    port = run_app_in_background
    output_file = tmp_path / "recorded.snmprec"

    argv = [
        "snmpsim-record-commands",
        f"--agent-udpv4-endpoint=127.0.0.1:{port}",
        f"--output-file={output_file}",
    ]

    if "v3" in request.node.callspec.id:
        # the responder serves each data file as an SNMPv3 context named after it
        argv += [
            "--protocol-version=3",
            "--v3-user=recorder",
            "--v3-auth-key=authkey123",
            "--v3-auth-proto=SHA",
            "--v3-context-name=public",
        ]

    else:
        argv.append("--community=public")

    if mode == "getbulk":
        argv.append("--use-getbulk")

    monkeypatch.setattr(sys, "argv", argv)

    assert cmd2rec_main() == 0

    with open(output_file, "rb") as recording:
        records = recording.read().decode("iso-8859-1").splitlines()

    served = {}

    for record in records:
        oid, tag, value = record.split("|", 2)
        served[oid] = bytes.fromhex(value).decode() if tag.endswith("x") else value

    assert served == {
        "1.3.6.1.2.1.1.1.0": "Test device",
        "1.3.6.1.2.1.1.2.0": "1.3.6.1.4.1.99999",
        "1.3.6.1.2.1.1.3.0": "123456",
        "1.3.6.1.2.1.2.2.1.2.1": "GigabitEthernet0/1",
        "1.3.6.1.2.1.2.2.1.5.1": "1000000000",
    }
