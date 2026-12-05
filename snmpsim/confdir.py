#
# This file is part of snmpsim software.
#
# Copyright (c) 2010-2019, Ilya Etingof <etingof@gmail.com>
# License: https://www.pysnmp.com/snmpsim/license.html
#
import os
import sys
import tempfile

# USERPROFILE on Windows, HOME elsewhere; also works where those are unset
HOME = os.path.expanduser("~")

if sys.platform[:3] == "win":
    variation = [
        os.path.join(HOME, "SNMP Simulator", "Variation"),
        os.path.join(os.environ["APPDATA"], "SNMP Simulator", "Variation"),
        os.path.join(os.environ["PROGRAMFILES"], "SNMP Simulator", "Variation"),
        os.path.join(os.path.split(__file__)[0], "variation"),
    ]
    data = [
        os.path.join(HOME, "SNMP Simulator", "Data"),
        os.path.join(os.environ["APPDATA"], "SNMP Simulator", "Data"),
        os.path.join(os.environ["PROGRAMFILES"], "SNMP Simulator", "Data"),
        os.path.join(os.path.split(__file__)[0], "data"),
    ]

elif sys.platform == "darwin":
    variation = [
        os.path.join(HOME, ".snmpsim", "variation"),
        os.path.join("/", "usr", "local", "share", "snmpsim", "variation"),
        os.path.join(sys.prefix, "snmpsim", "variation"),
        os.path.join(sys.prefix, "share", "snmpsim", "variation"),
        os.path.join(os.path.split(__file__)[0], "variation"),
    ]
    data = [
        os.path.join(HOME, ".snmpsim", "data"),
        os.path.join("/", "usr", "local", "share", "snmpsim", "data"),
        os.path.join(sys.prefix, "snmpsim", "data"),
        os.path.join(sys.prefix, "share", "snmpsim", "data"),
        os.path.join(os.path.split(__file__)[0], "data"),
    ]

else:
    variation = [
        os.path.join(HOME, ".snmpsim", "variation"),
        os.path.join(sys.prefix, "snmpsim", "variation"),
        os.path.join(sys.prefix, "share", "snmpsim", "variation"),
        os.path.join(os.path.split(__file__)[0], "variation"),
    ]
    data = [
        os.path.join(HOME, ".snmpsim", "data"),
        os.path.join(sys.prefix, "snmpsim", "data"),
        os.path.join(sys.prefix, "share", "snmpsim", "data"),
        os.path.join(os.path.split(__file__)[0], "data"),
    ]

cache = os.path.join(tempfile.gettempdir(), "snmpsim")
