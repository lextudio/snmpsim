#
# This file is part of snmpsim software.
#
# Copyright (c) 2010-2019, Ilya Etingof <etingof@gmail.com>
# License: https://www.pysnmp.com/snmpsim/license.html
#
import bz2

from pyasn1.codec.ber import encoder
from pyasn1.error import PyAsn1Error
from pyasn1.type import univ

from snmpsim import error
from snmpsim.grammar import snmprec
from snmpsim.record import dump


class SnmprecRecord(dump.DumpRecord):
    grammar = snmprec.SnmprecGrammar()
    ext = "snmprec"

    # https://docs.python.org/3/reference/lexical_analysis.html#literals
    ESCAPE_CHARS = {
        92: 92,
        39: 39,
        34: 34,
        97: 7,
        98: 8,
        102: 12,
        110: 10,
        114: 13,
        116: 9,
        118: 11,
    }

    @staticmethod
    def unpack_tag(tag):
        if tag.endswith("x") or tag.endswith("e"):
            return tag[:-1], tag[-1]

        else:
            return tag, None

    def evaluate_raw_string(self, escaped):
        """Evaluates raw Python string like `ast.literal_eval` does"""
        unescaped = []
        hexdigit = None
        escape = False

        for char in escaped:
            number = ord(char)

            if hexdigit is not None:
                if hexdigit:
                    number = (int(hexdigit, 16) << 4) + int(char, 16)
                    hexdigit = None

                else:
                    hexdigit = char
                    continue

            if escape:
                escape = False

                try:
                    number = self.ESCAPE_CHARS[number]

                except KeyError:
                    if number == 120:
                        hexdigit = ""
                        continue

                    raise ValueError("Unknown escape character %c" % char)

            elif number == 92:  # '\'
                escape = True
                continue

            unescaped.append(number)

        return unescaped

    @staticmethod
    def coerce_value(value):
        """Make sure the value can be BER-encoded, repair it where possible.

        The only SNMP type which builds fine but blows up at encoding time is
        OBJECT IDENTIFIER: pyasn1 accepts a single-arc OID such as `0` while
        BER has no representation for it - the first two arcs always share the
        first sub-identifier.

        A device cannot have put such an OID on the wire, so a single-arc
        value in a recording is a lossy dump of `<arc>.0` (`0` is the very
        common `zeroDotZero`). We restore the missing arc, which makes the
        agent send exactly the bytes the device did, rather than dropping the
        record.

        Anything else that cannot be encoded (an empty OID, a hex-encoded OID
        which did not decode into a value) is rejected so that the caller can
        handle it gracefully.
        """
        if isinstance(value, univ.ObjectIdentifier):
            if not value.isValue:
                raise error.BrokenRecordError("OID value is not decodable")

            if len(value) == 1:
                value = value.clone(tuple(value) + (0,))

            if not len(value):
                raise error.BrokenRecordError("empty OID value")

            # pyasn1 builds OIDs which BER cannot encode (`7.0`, `1.40`, ...) and
            # only fails when the response is encoded, dropping it silently
            try:
                encoder.encode(value)

            except PyAsn1Error as exc:
                raise error.BrokenRecordError(f"OID value cannot be BER-encoded: {exc}")

        return value

    def evaluate_value(self, oid, tag, value, **context):
        tag, encoding_id = self.unpack_tag(tag)

        try:
            if encoding_id == "e":
                value = self.evaluate_raw_string(value)

                return oid, tag, self.coerce_value(self.grammar.TAG_MAP[tag](value))

            elif encoding_id == "x":
                if isinstance(value, bytes):
                    value = value.decode("iso-8859-1")

                return (
                    oid,
                    tag,
                    self.coerce_value(self.grammar.TAG_MAP[tag](hexValue=value)),
                )

            else:
                return oid, tag, self.coerce_value(self.grammar.TAG_MAP[tag](value))

        except Exception as exc:
            # keep the kind of the error: only broken records may be skipped
            raise (
                error.BrokenRecordError
                if isinstance(exc, error.BrokenRecordError)
                else error.SnmpsimError
            )("value evaluation error for tag %r, value %r: %s" % (tag, value, exc))

    def format_value(self, oid, value, **context):
        if "nohex" in context and context["nohex"]:
            hexvalue = None

        else:
            hexvalue = self.grammar.hexify_value(value)

        text_tag = self.grammar.get_tag_by_type(value)

        if hexvalue:
            text_tag, text_value = text_tag + "x", hexvalue

        else:
            try:
                text_value = repr(value.asOctets())

                if text_value.startswith("b"):
                    text_value = text_value[1:]

                text_value = text_value[1:-1]

                if "\\" in text_value:
                    text_tag += "e"

            except AttributeError:
                text_value = str(value)

        return self.format_oid(oid), text_tag, text_value


class CompressedSnmprecRecord(SnmprecRecord):
    ext = "snmprec.bz2"

    @staticmethod
    def open(path, flags="rb"):
        return bz2.BZ2File(path, flags)
