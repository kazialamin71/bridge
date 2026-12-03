#!/usr/bin/env python3
"""
Pretend to be an Agappe FAB120, using the exact message shapes from
section 3 of Agappe's LIS Interface Manual. Proves the whole chain works
before touching the real machine.

    python3 simulate_fab120.py --host 127.0.0.1 --port 5200
    python3 simulate_fab120.py --calibration
    python3 simulate_fab120.py --qc
    python3 simulate_fab120.py --query 12345678     # QRY^Q02 sample lookup
"""
import argparse
import socket
from datetime import datetime

SB, EB, CR = b"\x0b", b"\x1c", b"\x0d"


def _fields(n, **indexed):
    """Build a segment's field list of length n, field[i] = indexed['fN'].

    Building by explicit index (field2=..., field7=...) rather than typing
    out a run of pipes avoids the classic HL7 bug: miscounting empty
    fields by hand and silently shifting everything after them.
    """
    f = [""] * (n + 1)
    for key, value in indexed.items():
        f[int(key[1:])] = value
    return f


def build_sample(sample_id, now):
    """Spec section 3.2 worked example: patient Mike, TBil/ALT/AST."""
    obr = _fields(18, f1="1", f2=sample_id, f3="10", f5="Y", f7=now,
                  f13="Routine chemistry", f14=now, f15="Serum",
                  f16="Tester", f18="")
    obr[0] = "OBR"
    segs = [
        rf"MSH|^~\&|||||{now}||ORU^R01|1|P|2.5||||0||UNICODE|||",
        r"PID|1||1||Mike||19850101000000|M",
        "|".join(obr),
        rf"OBX|1|NM|2|TBil|100||||||F||100|{now}||||{now}",
        rf"OBX|2|NM|5|ALT|98.2||||||F||98.2|{now}||||{now}",
        rf"OBX|3|NM|6|AST|26.4||||||F||26.4|{now}||||{now}",
    ]
    return "\r".join(segs) + "\r"


def build_calibration(item_no, now):
    """MSH-16=1: two-point linear calibration, one liquid level.

    Field numbers follow spec section 3's calibration OBR table: 2=item
    no, 3=item name, 7=cal time, 9=cal rule (1=two-point linear),
    11=qty of liquids, 12-17=per-liquid no/name/lot/valid/std/level,
    18=response, 19=qty of params, 20=param values (K^R0 for this rule).
    """
    obr = _fields(20, f1="1", f2=item_no, f3="Glucose", f7=now, f9="1",
                  f11="1", f12="CAL01", f13="GlucCal", f14="LOT2701",
                  f15="20270101", f16="100", f17="H", f18="OK", f19="2",
                  f20="1.02^0.5")
    obr[0] = "OBR"
    segs = [
        rf"MSH|^~\&|||||{now}||ORU^R01|2|P|2.5||||1||UNICODE|||",
        "|".join(obr),
    ]
    return "\r".join(segs) + "\r"


def build_qc(item_no, now):
    """MSH-16=2: one QC level result.

    Field numbers follow spec section 3's QC OBR table: 2=item no,
    3=item name, 7=qc time, 11=qty of QC, 12-15=qc no/name/lot/valid,
    17=level, 18=mean, 19=SD, 20=result.
    """
    obr = _fields(20, f1="1", f2=item_no, f3="Glucose", f7=now, f11="1",
                  f12="QC01", f13="QC Level 1", f14="QCLOT1",
                  f15="20270101", f17="L", f18="95.0", f19="3.0",
                  f20="97.2")
    obr[0] = "OBR"
    segs = [
        rf"MSH|^~\&|||||{now}||ORU^R01|3|P|2.5||||2||UNICODE|||",
        "|".join(obr),
    ]
    return "\r".join(segs) + "\r"


def build_query(barcode, now):
    """Spec section 3.3: QRY^Q02 sample-application request by barcode."""
    segs = [
        rf"MSH|^~\&|||||{now}||QRY^Q02|4|P|2.5||||||UNICODE",
        rf"QRD|{now}|R|D|4|||RD|^{barcode}|^OTH||{barcode}",
        rf"QRF||{now[:8]}000000|{now}|||RCT|COR|ALL",
    ]
    return "\r".join(segs) + "\r"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5200)
    ap.add_argument("--sample", default=None)
    ap.add_argument("--calibration", action="store_true")
    ap.add_argument("--qc", action="store_true")
    ap.add_argument("--query", default=None, help="barcode to look up")
    args = ap.parse_args()

    now = datetime.now().strftime("%Y%m%d%H%M%S")
    sample_id = args.sample or now[-6:]

    if args.query:
        message, label = build_query(args.query, now), f"query {args.query}"
    elif args.calibration:
        message, label = build_calibration("1", now), "calibration"
    elif args.qc:
        message, label = build_qc("1", now), "QC"
    else:
        message, label = build_sample(sample_id, now), f"sample {sample_id}"

    with socket.create_connection((args.host, args.port), timeout=15) as sock:
        sock.sendall(SB + message.encode("utf-8") + EB + CR)
        print(f"Sent {label} ({len(message)} bytes)")
        reply = sock.recv(8192)
        print("Reply from bridge:")
        print(reply.decode("utf-8", "replace")
              .replace("\x0b", "").replace("\x1c", "").replace("\r", "\n"))


if __name__ == "__main__":
    main()
