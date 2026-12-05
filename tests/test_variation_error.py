"""A failing variation module is reported, never stepped over (unlike a broken record).

Its error may be transient (a database which is down for a moment), so the
client has to see it rather than get the data silently left out.
"""

import asyncio
import os
import sys
import threading
import time

import pytest
from pysnmp.hlapi.asyncio import *

from snmpsim import confdir
from snmpsim.commands.responder import main as responder_main

TIME_OUT = int(os.getenv("SNMPSIM_TEST_TIMEOUT", "15"))
PORT_NUMBER = 1623  # Using a unique port to avoid conflicts with other tests


@pytest.fixture(autouse=True)
def setup_args(monkeypatch):
    # the responder stores the variation modules path process-wide, put it back
    monkeypatch.setattr(confdir, "variation", confdir.variation)

    original_argv = sys.argv
    data_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
    data_dir = os.path.join(data_dir, "variation-error")
    sys.argv = [
        "responder.py",
        f"--data-dir={data_dir}",
        f"--variation-modules-dir={os.path.join(data_dir, 'modules')}",
        f"--agent-udpv4-endpoint=127.0.0.1:{PORT_NUMBER}",
        f"--timeout={TIME_OUT}",
    ]
    yield
    sys.argv = original_argv


@pytest.fixture
def run_app_in_background():
    def target():
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            responder_main()
        except KeyboardInterrupt:
            print("Application interrupted.")
        finally:
            print("Application stopped.")
            loop.close()

    app_thread = threading.Thread(target=target)
    app_thread.start()
    time.sleep(1)
    yield
    app_thread.join(timeout=TIME_OUT)


@pytest.mark.asyncio
async def test_failing_variation_module_is_not_stepped_over(run_app_in_background):
    snmpEngine = SnmpEngine()

    try:
        transport = await UdpTransportTarget.create(
            ("localhost", PORT_NUMBER), retries=0
        )

        async def ask(command, oid):
            errorIndication, errorStatus, errorIndex, varBinds = await command(
                snmpEngine,
                CommunityData("public"),
                transport,
                ContextData(),
                ObjectType(ObjectIdentity(oid)),
            )

            assert errorIndication is None, f"Error: {errorIndication}"
            assert errorStatus == 0, f"Error status: {errorStatus}"

            return str(varBinds[0][0]), varBinds[0][1].prettyPrint()

        # GET: the usual answer for a record which cannot be served
        assert await ask(get_cmd, "1.3.6.1.2.1.1.2.0") == (
            "1.3.6.1.2.1.1.2.0",
            "No Such Instance currently exists at this OID",
        )

        # GETNEXT onto the failing record: the error is returned for it, the
        # record behind it ("third") is not served in its place
        assert await ask(next_cmd, "1.3.6.1.2.1.1.1.0") == (
            "1.3.6.1.2.1.1.1.0",
            "No more variables left in this MIB View",
        )

    finally:
        if snmpEngine.transport_dispatcher:
            snmpEngine.transport_dispatcher.close_dispatcher()

        await asyncio.sleep(TIME_OUT)
