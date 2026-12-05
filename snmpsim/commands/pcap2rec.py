#
# This file is part of snmpsim software.
#
# Copyright (c) 2010-2019, Ilya Etingof <etingof@gmail.com>
# License: https://www.pysnmp.com/snmpsim/license.html
#
# SNMP Simulator MIB to data file converter
#
import argparse
import bisect
import functools
import os
import socket
import struct
import sys
import time
import traceback

from pyasn1 import debug as pyasn1_debug
from pyasn1.codec.ber import decoder
from pyasn1.error import PyAsn1Error
from pyasn1.type import univ
from pysnmp import debug as pysnmp_debug
from pysnmp.carrier.asyncio.dgram import udp
from pysnmp.error import PySnmpError
from pysnmp.proto import api
from pysnmp.proto import rfc1905
from pysnmp.proto.rfc1902 import Bits
from pysnmp.proto.rfc1902 import Integer32
from pysnmp.proto.rfc1902 import OctetString
from pysnmp.proto.rfc1902 import Unsigned32
from pysnmp.smi import builder
from pysnmp.smi import compiler
from pysnmp.smi import rfc1902
from pysnmp.smi import view

from snmpsim import confdir
from snmpsim import error
from snmpsim import log
from snmpsim import utils
from snmpsim.record import dump
from snmpsim.record import mvc
from snmpsim.record import sap
from snmpsim.record import snmprec
from snmpsim.record import walk

pcap = utils.try_load("pcap")


class CaptureFile:
    """Packets out of a classic libpcap file.

    Reading a file needs nothing but the file format, so this covers the
    common case on its own. Live capture still goes through pylibpcap, which
    is what puts an interface into promiscuous mode.
    """

    # magic number -> byte order of everything that follows
    BYTE_ORDERS = {
        b"\xa1\xb2\xc3\xd4": ">",
        b"\xd4\xc3\xb2\xa1": "<",
        b"\xa1\xb2\x3c\x4d": ">",
        b"\x4d\x3c\xb2\xa1": "<",
    }

    # the two magic numbers above which timestamp fractions in nanoseconds
    NANOSECONDS = (b"\xa1\xb2\x3c\x4d", b"\x4d\x3c\xb2\xa1")

    PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"

    def __init__(self, path):
        self._file = open(path, "rb")

        magic = self._file.read(4)

        try:
            self._byte_order = self.BYTE_ORDERS[magic]

        except KeyError:
            self._file.close()

            if magic == self.PCAPNG_MAGIC:
                raise error.SnmpsimError(
                    "%s is a pcapng file, convert it first: "
                    "editcap -F pcap %s <outfile>" % (path, path)
                )

            raise error.SnmpsimError("%s is not a libpcap capture file" % path)

        self._divisor = 1e9 if magic in self.NANOSECONDS else 1e6

        header = self._file.read(20)

        if len(header) < 20:
            self._file.close()
            raise error.SnmpsimError("%s is truncated" % path)

        (self._datalink,) = struct.unpack(self._byte_order + "I", header[16:20])

    def datalink(self):
        return self._datalink

    def __iter__(self):
        while True:
            header = self._file.read(16)

            if len(header) < 16:
                return

            _, _, captured, _ = struct.unpack(self._byte_order + "IIII", header)
            seconds, fraction = struct.unpack(self._byte_order + "II", header[:8])

            data = self._file.read(captured)

            if len(data) < captured:
                return

            yield len(data), data, seconds + fraction / self._divisor

    def close(self):
        self._file.close()


RECORD_TYPES = {
    dump.DumpRecord.ext: dump.DumpRecord(),
    mvc.MvcRecord.ext: mvc.MvcRecord(),
    sap.SapRecord.ext: sap.SapRecord(),
    walk.WalkRecord.ext: walk.WalkRecord(),
    snmprec.SnmprecRecord.ext: snmprec.SnmprecRecord(),
    snmprec.CompressedSnmprecRecord.ext: snmprec.CompressedSnmprecRecord(),
}

DESCRIPTION = (
    "Snoops network traffic for SNMP responses, builds SNMP Simulator "
    "data files. Can read capture files or listen live network interface."
)


class SnmprecRecord(snmprec.SnmprecRecord):
    def format_value(self, oid, value, **context):
        (text_oid, text_tag, text_value) = snmprec.SnmprecRecord.format_value(
            self, oid, value
        )

        if context["variationModule"]:
            (plain_oid, plain_tag, plain_value) = snmprec.SnmprecRecord.format_value(
                self, oid, value, nohex=True
            )

            if plain_tag != text_tag:
                context["hextag"], context["hexvalue"] = text_tag, text_value

            else:
                text_tag, text_value = plain_tag, plain_value

            handler = context["variationModule"]["record"]

            text_oid, text_tag, text_value = handler(
                text_oid, text_tag, text_value, **context
            )

        elif "stopFlag" in context and context["stopFlag"]:
            raise error.NoDataNotification()

        return text_oid, text_tag, text_value


def _parse_mib_object(arg, last=False):
    if "::" in arg:
        return rfc1902.ObjectIdentity(*arg.split("::", 1), last=last)

    else:
        return univ.ObjectIdentifier(arg)


def main():
    variation_module = None
    endpoints = {}
    contexts = {}

    stats = {
        "UDP packets": 0,
        "IP packets": 0,
        "bad packets": 0,
        "empty packets": 0,
        "unknown L2 protocol": 0,
        "SNMP errors": 0,
        "SNMP exceptions": 0,
        "agents seen": 0,
        "contexts seen": 0,
        "snapshots taken": 0,
        "Response PDUs seen": 0,
        "OIDs seen": 0,
    }

    parser = argparse.ArgumentParser(description=DESCRIPTION)

    parser.add_argument("-v", "--version", action="version", version=utils.TITLE)

    parser.add_argument(
        "--quiet", action="store_true", help="Do not print out informational messages"
    )

    parser.add_argument(
        "--debug",
        choices=pysnmp_debug.FLAG_MAP,
        action="append",
        type=str,
        default=[],
        help="Enable one or more categories of SNMP debugging.",
    )

    parser.add_argument(
        "--debug-asn1",
        choices=pyasn1_debug.FLAG_MAP,
        action="append",
        type=str,
        default=[],
        help="Enable one or more categories of ASN.1 debugging.",
    )

    parser.add_argument(
        "--logging-method",
        type=lambda x: x.split(":"),
        metavar="=<%s[:args]>]" % "|".join(log.METHODS_MAP),
        default="stderr",
        help="Logging method.",
    )

    parser.add_argument(
        "--log-level",
        choices=log.LEVELS_MAP,
        type=str,
        default="info",
        help="Logging level.",
    )

    parser.add_argument(
        "--start-object",
        metavar="<MIB::Object|OID>",
        type=_parse_mib_object,
        default=univ.ObjectIdentifier("1.3.6"),
        help="Drop all simulation data records prior to this OID specified "
        "as MIB object (MIB::Object) or OID (1.3.6.)",
    )

    parser.add_argument(
        "--stop-object",
        metavar="<MIB::Object|OID>",
        type=functools.partial(_parse_mib_object, last=True),
        help="Drop all simulation data records after this OID specified "
        "as MIB object (MIB::Object) or OID (1.3.6.)",
    )

    parser.add_argument(
        "--mib-source",
        dest="mib_sources",
        metavar="<URI|PATH>",
        action="append",
        type=str,
        default=["https://mibs.pysnmp.com/asn1/@mib@"],
        help="One or more URIs pointing to a collection of ASN.1 MIB files."
        'Optional "@mib@" token gets replaced with desired MIB module '
        "name during MIB search.",
    )

    parser.add_argument(
        "--destination-record-type",
        choices=RECORD_TYPES,
        default="snmprec",
        help="Produce simulation data with record of this type",
    )

    parser.add_argument(
        "--output-file",
        metavar="<FILE>",
        type=str,
        help="SNMP simulation data file to write records to",
    )

    variation_group = parser.add_argument_group("Simulation data variation options")

    variation_group.add_argument(
        "--variation-modules-dir",
        action="append",
        type=str,
        help="Search variation module by this path",
    )

    variation_group.add_argument(
        "--variation-module",
        type=str,
        help="Pass gathered simulation data through this variation module",
    )

    variation_group.add_argument(
        "--variation-module-options",
        type=str,
        default="",
        help="Variation module options",
    )

    parser.add_argument(
        "--output-dir",
        metavar="<FILE>",
        type=str,
        default=".",
        help="SNMP simulation data directory to place captured traffic in "
        "form of simulation records. File names reflect traffic sources "
        "on the network.",
    )

    variation_group.add_argument(
        "--transport-id-offset",
        type=int,
        default=0,
        help="When arranging simulation data files, start enumerating "
        "receiving transport endpoints from this number.",
    )

    traffic_group = parser.add_argument_group("Traffic capturing options")

    traffic_group.add_argument(
        "--packet-filter",
        type=str,
        default="udp and src port 161",
        help="Traffic filter (in tcpdump syntax) to use for picking SNMP "
        "packets out of the rest of the traffic.",
    )

    variation_group.add_argument(
        "--listen-interface", type=str, help="Listen on this network interface."
    )

    parser.add_argument(
        "--promiscuous-mode",
        action="store_true",
        help="Attempt to switch NIC to promiscuous mode. Depending on the "
        "network, this may make traffic of surrounding machines visible. "
        "Might require superuser privileges.",
    )

    parser.add_argument(
        "--capture-file",
        metavar="<FILE>",
        type=str,
        help="PCAP file with SNMP simulation data file to read from "
        "instead of listening on a NIC.",
    )

    args = parser.parse_args()

    if args.listen_interface and not pcap:
        sys.stderr.write(
            "ERROR: live capture needs the pylibpcap package, which is "
            "missing. Capture the traffic with tcpdump instead and pass the "
            "file with --capture-file.\r\n"
        )
        parser.print_usage(sys.stderr)
        return 1

    proc_name = os.path.basename(sys.argv[0])

    try:
        log.set_logger(proc_name, *args.logging_method, force=True)

        if args.log_level:
            log.set_level(args.log_level)

    except error.SnmpsimError as exc:
        sys.stderr.write("%s\r\n%s\r\n" % exc)
        parser.print_usage(sys.stderr)
        sys.exit(1)

    if isinstance(args.start_object, rfc1902.ObjectIdentity) or isinstance(
        args.stop_object, rfc1902.ObjectIdentity
    ):
        mib_builder = builder.MibBuilder()

        mib_view_controller = view.MibViewController(mib_builder)

        try:
            compiler.add_mib_compiler(mib_builder, sources=args.mib_sources)

            if isinstance(args.start_object, rfc1902.ObjectIdentity):
                args.start_object.resolve_with_mib(mib_view_controller)

            if isinstance(args.stop_object, rfc1902.ObjectIdentity):
                args.stop_object.resolve_with_mib(mib_view_controller)

        except PySnmpError as exc:
            sys.stderr.write("ERROR: %s\r\n" % exc)
            return 1

    # Load variation module

    if args.variation_module:
        for variation_modules_dir in args.variation_modules_dir or confdir.variation:
            log.info(
                'Scanning "%s" directory for variation '
                "modules..." % variation_modules_dir
            )

            if not os.path.exists(variation_modules_dir):
                log.info('Directory "%s" does not exist' % variation_modules_dir)
                continue

            mod = os.path.join(variation_modules_dir, args.variation_module + ".py")
            if not os.path.exists(mod):
                log.info('Variation module "%s" not found' % mod)
                continue

            ctx = {"path": mod, "moduleContext": {}}

            try:
                with open(mod) as fl:
                    exec(compile(fl.read(), mod, "exec"), ctx)

            except Exception as exc:
                log.error('Variation module "%s" execution failure: %s' % (mod, exc))
                return 1

            variation_module = ctx
            log.info('Variation module "%s" loaded' % args.variation_module)
            break

        else:
            log.error('variation module "%s" not found' % args.variation_module)
            return 1

    # Variation module initialization

    if variation_module:
        log.info("Initializing variation module...")

        for handler in ("init", "record", "shutdown"):
            if handler not in variation_module:
                log.error(
                    'missing "%s" handler at variation module '
                    '"%s"' % (handler, args.variation_module)
                )
                return 1

        handler = variation_module["init"]

        try:
            handler(
                options=args.variation_module_options,
                mode="recording",
                startOID=args.start_object,
                stopOID=args.stop_object,
            )

        except Exception as exc:
            log.error(
                'Variation module "%s" initialization '
                "FAILED: %s" % (args.variation_module, exc)
            )

        else:
            log.info('Variation module "%s" initialization OK' % args.variation_module)

    capture = None

    if args.listen_interface:
        capture = pcap.pcapObject()

        if not args.quiet:
            log.msg(
                "Listening on interface %s in %spromiscuous "
                "mode"
                % (args.listen_interface, "" if args.promiscuous_mode else "non-")
            )

        try:
            capture.open_live(args.listen_interface, 65536, args.promiscuous_mode, 1000)

        except Exception as exc:
            log.error(
                "Error opening interface %s for snooping: "
                "%s" % (args.listen_interface, exc)
            )
            return 1

    elif args.capture_file:
        if not args.quiet:
            log.info("Opening capture file %s" % args.capture_file)

        try:
            capture = CaptureFile(args.capture_file)

        except Exception as exc:
            log.error(
                "Error opening capture file %s for reading: "
                "%s" % (args.capture_file, exc)
            )
            return 1

    else:
        sys.stderr.write("ERROR: no capture file or live interface specified\r\n")
        parser.print_usage(sys.stderr)
        return 1

    if args.packet_filter and args.listen_interface:
        if not args.quiet:
            log.info('Applying packet filter "%s"' % args.packet_filter)

        capture.setfilter(args.packet_filter, 0, 0)

    elif args.packet_filter and not args.quiet:
        log.info(
            'Ignoring packet filter "%s": it applies to live capture only, '
            "packets read from a file are sorted out by decoding them"
            % args.packet_filter
        )

    if not args.quiet:
        log.info(
            "Processing records from %still "
            "%s"
            % (
                "the beginning " if args.start_object else args.start_object,
                args.stop_object if args.stop_object else "the end",
            )
        )

    def parse_packet(raw):
        pkt = {}

        # http://www.tcpdump.org/linktypes.html
        ll_headers = {0: 4, 1: 14, 108: 4, 228: 0}

        if capture.datalink() in ll_headers:
            raw = raw[ll_headers[capture.datalink()] :]

        else:
            stats["unknown L2 protocol"] += 1

        pkt["version"] = (raw[0] & 0xF0) >> 4
        pkt["header_len"] = raw[0] & 0x0F
        pkt["tos"] = raw[1]
        (pkt["total_len"],) = struct.unpack("!H", raw[2:4])
        (pkt["id"],) = struct.unpack("!H", raw[4:6])
        pkt["flags"] = (raw[6] & 0xE0) >> 5
        pkt["fragment_offset"] = struct.unpack("!H", raw[6:8])[0] & 0x1FFF
        pkt["ttl"] = raw[8]
        pkt["protocol"] = raw[9]
        (pkt["checksum"],) = struct.unpack("!H", raw[10:12])
        pkt["source_address"] = socket.inet_ntoa(raw[12:16])
        pkt["destination_address"] = socket.inet_ntoa(raw[16:20])

        if pkt["header_len"] > 5:
            pkt["options"] = raw[20 : 4 * (pkt["header_len"] - 5)]

        else:
            pkt["options"] = None

        raw = raw[4 * pkt["header_len"] :]

        if pkt["protocol"] == 17:
            (pkt["source_port"],) = struct.unpack("!H", raw[0:2])
            (pkt["destination_port"],) = struct.unpack("!H", raw[2:4])
            raw = raw[8:]
            stats["UDP packets"] += 1

        pkt["data"] = raw
        stats["IP packets"] += 1

        return pkt

    def handle_snmp_message(d, t, private={}):
        msg_ver = api.decodeMessageVersion(d["data"])

        if msg_ver in api.PROTOCOL_MODULES:
            p_mod = api.PROTOCOL_MODULES[msg_ver]

        else:
            stats["bad packets"] += 1
            return

        try:
            rsp_msg, whole_msg = decoder.decode(d["data"], asn1Spec=p_mod.Message())

        except PyAsn1Error:
            stats["bad packets"] += 1
            return

        if rsp_msg["data"].getName() == "response":
            rsp_pdu = p_mod.apiMessage.get_pdu(rsp_msg)
            error_status = p_mod.apiPDU.get_error_status(rsp_pdu)

            if error_status:
                stats["SNMP errors"] += 1

            else:
                endpoint = d["source_address"], d["source_port"]

                if endpoint not in endpoints:
                    endpoints[endpoint] = udp.DOMAIN_NAME + (
                        args.transport_id_offset + len(endpoints),
                    )
                    stats["agents seen"] += 1

                context = "{}/{}".format(
                    p_mod.ObjectIdentifier(endpoints[endpoint]),
                    p_mod.apiMessage.get_community(rsp_msg),
                )

                if context not in contexts:
                    contexts[context] = {}
                    stats["contexts seen"] += 1

                context = "{}/{}".format(
                    p_mod.ObjectIdentifier(endpoints[endpoint]),
                    p_mod.apiMessage.get_community(rsp_msg),
                )

                stats["Response PDUs seen"] += 1

                if "basetime" not in private:
                    private["basetime"] = t

                for oid, value in p_mod.apiPDU.get_varbinds(rsp_pdu):
                    if oid < args.start_object:
                        continue

                    if args.stop_object and oid >= args.stop_object:
                        continue

                    if oid in contexts[context]:
                        if value != contexts[context][oid]:
                            stats["snapshots taken"] += 1

                    else:
                        contexts[context][oid] = [], []

                    contexts[context][oid][0].append(t - private["basetime"])
                    contexts[context][oid][1].append(value)

                    stats["OIDs seen"] += 1

    def handle_packet(pktlen, data, timestamp):
        if not data:
            stats["empty packets"] += 1
            return

        handle_snmp_message(parse_packet(data), timestamp)

    try:
        if args.listen_interface:
            log.msg(
                'Listening on interface "%s", kill me when you '
                "are done." % args.listen_interface
            )

            while True:
                capture.dispatch(1, handle_packet)

        elif args.capture_file:
            log.info('Processing capture file "%s"....' % args.capture_file)

            for packet in capture:
                handle_packet(*packet)

    except (TypeError, KeyboardInterrupt):
        log.info("Shutting down process...")

    finally:
        data_file_handler = SnmprecRecord()

        for context in contexts:
            ext = os.path.extsep
            ext += RECORD_TYPES[args.destination_record_type].ext

            filename = os.path.join(args.output_dir, context + ext)

            if not args.quiet:
                log.info("Creating simulation context %s at %s" % (context, filename))

            os.makedirs(os.path.dirname(filename), exist_ok=True)

            record = RECORD_TYPES[args.destination_record_type]

            try:
                output_file = record.open(filename, "wb")

            except OSError as exc:
                log.error(f"writing {filename}: {exc}")
                return 1

            count = total = iteration = 0
            time_offset = 0
            req_time = time.time()

            oids = sorted(contexts[context])
            oids.append(oids[-1])  # duplicate last OID to trigger stopFlag

            while True:
                for oid in oids:
                    timeline, values = contexts[context][oid]

                    value = values[
                        min(len(values) - 1, bisect.bisect_left(timeline, time_offset))
                    ]

                    if value.tagSet in (
                        rfc1905.NoSuchObject.tagSet,
                        rfc1905.NoSuchInstance.tagSet,
                        rfc1905.EndOfMibView.tagSet,
                    ):
                        stats["SNMP exceptions"] += 1
                        continue

                    # remove value enumeration

                    if value.tagSet == Integer32.tagSet:
                        value = Integer32(value)

                    if value.tagSet == Unsigned32.tagSet:
                        value = Unsigned32(value)

                    if value.tagSet == Bits.tagSet:
                        value = OctetString(value)

                    # Build .snmprec record

                    ctx = {
                        "origOid": oid,
                        "origValue": value,
                        "count": count,
                        "total": total,
                        "iteration": iteration,
                        "reqTime": req_time,
                        "startOID": args.start_object,
                        "stopOID": args.stop_object,
                        "stopFlag": oids.index(oid) == len(oids) - 1,
                        "variationModule": variation_module,
                    }

                    try:
                        line = data_file_handler.format(oid, value, **ctx)

                    except error.MoreDataNotification as exc:
                        count = 0
                        iteration += 1

                        moreDataNotification = exc
                        if "period" in moreDataNotification:
                            time_offset += moreDataNotification["period"]
                            log.info(
                                "%s OIDs dumped, advancing time window to "
                                "%.2f sec(s)..." % (total, time_offset)
                            )
                        break

                    except error.NoDataNotification:
                        pass

                    except error.SnmpsimError as exc:
                        log.error(exc)
                        continue

                    else:
                        output_file.write(line)

                        count += 1
                        total += 1

                else:
                    break

            output_file.flush()
            output_file.close()

        if variation_module:
            log.info('Shutting down variation module "%s"...' % args.variation_module)

            handler = variation_module["shutdown"]

            try:
                handler(options=args.variation_module_options, mode="recording")

            except Exception as exc:
                log.error(
                    'Variation module "%s" shutdown FAILED: '
                    "%s" % (args.variation_module, exc)
                )

            else:
                log.info('Variation module "%s" shutdown OK' % args.variation_module)

        if args.listen_interface:
            log.info(
                """\
PCap statistics:
    packets snooped: %s
    packets dropped: %s
    packets dropped: by interface %s\
    """
                % capture.stats()
            )

        log.info(
            """\
SNMP statistics:
    %s\
    """
            % "    ".join(["%s: %s\r\n" % kv for kv in stats.items()])
        )

    return 0


if __name__ == "__main__":
    try:
        rc = main()

    except KeyboardInterrupt:
        sys.stderr.write("shutting down process...")
        rc = 0

    except Exception as exc:
        sys.stderr.write("process terminated: %s" % exc)

        for line in traceback.format_exception(*sys.exc_info()):
            sys.stderr.write(line.replace("\n", ";"))
        rc = 1

    sys.exit(rc)
