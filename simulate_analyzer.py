#!/usr/bin/env python3
"""
Pretend to be a BC-5150, using the exact message shape from section 5.1
of the Mindray HL7 protocol document. Proves the whole chain works
before you touch the real machine.

    python3 simulate_analyzer.py --host 127.0.0.1 --port 5100
    python3 simulate_analyzer.py --qc          # send a QC message instead
    python3 simulate_analyzer.py --worklist    # send an ORM^O01 query
"""
import argparse
import socket
from datetime import datetime

SB, EB, CR = b"\x0b", b"\x1c", b"\x0d"

# (code, name, encodesys, value, unit, ref range, flag) — codes per spec 5.8
PARAMS = [
    ("6690-2",  "WBC",     "LN", "7.52",  "10*9/L",  "4.00-10.00",  "N"),
    ("751-8",   "NEU#",    "LN", "4.69",  "10*9/L",  "2.00-7.00",   "N"),
    ("770-8",   "NEU%",    "LN", "62.4",  "%",       "50.0-70.0",   "N"),
    ("731-0",   "LYM#",    "LN", "2.11",  "10*9/L",  "0.80-4.00",   "N"),
    ("736-9",   "LYM%",    "LN", "28.1",  "%",       "20.0-40.0",   "N"),
    ("742-7",   "MON#",    "LN", "0.51",  "10*9/L",  "0.12-1.20",   "N"),
    ("5905-5",  "MON%",    "LN", "6.8",   "%",       "3.0-12.0",    "N"),
    ("711-2",   "EOS#",    "LN", "0.16",  "10*9/L",  "0.02-0.50",   "N"),
    ("713-8",   "EOS%",    "LN", "2.1",   "%",       "0.5-5.0",     "N"),
    ("704-7",   "BAS#",    "LN", "0.05",  "10*9/L",  "0.00-0.10",   "N"),
    ("706-2",   "BAS%",    "LN", "0.6",   "%",       "0.0-1.0",     "N"),
    ("789-8",   "RBC",     "LN", "3.11",  "10*12/L", "3.50-5.50",   "L"),
    ("718-7",   "HGB",     "LN", "95.0",  "g/L",     "110.0-160.0", "L~A"),
    ("4544-3",  "HCT",     "LN", "31.2",  "%",       "37.0-54.0",   "L"),
    ("787-2",   "MCV",     "LN", "88.5",  "fL",      "80.0-100.0",  "N"),
    ("785-6",   "MCH",     "LN", "30.1",  "pg",      "27.0-34.0",   "N"),
    ("786-4",   "MCHC",    "LN", "340",   "g/L",     "320-360",     "N"),
    ("788-0",   "RDW-CV",  "LN", "13.2",  "%",       "11.0-16.0",   "N"),
    ("21000-5", "RDW-SD",  "LN", "42.1",  "fL",      "35.0-56.0",   "N"),
    ("777-3",   "PLT",     "LN", "256",   "10*9/L",  "100-300",     "N"),
    ("32623-1", "MPV",     "LN", "9.8",   "fL",      "6.5-12.0",    "N"),
    ("32207-3", "PDW",     "LN", "15.7",  "",        "15.0-17.0",   "N"),
    ("10002",   "PCT",     "99MRC", "0.251", "%",    "0.108-0.282", "N"),
]

ALERTS = [
    ("12014", "Anemia",                "T"),
    ("12013", "RBC Abnormal distribution", "F"),
    ("34165-1", "Imm Granulocytes?",    "F"),
]


def build_obr(sample_id, now):
    """OBR with fields placed by index, per spec table 4-6.

    Built positionally rather than by hand-counting pipes, so that
    OBR-32 (operator) really lands at index 32.
    """
    f = [""] * 33
    f[0], f[1] = "OBR", "1"
    f[3] = sample_id                              # OBR-3  sample ID
    f[4] = "00001^Automated Count^99MRC"          # OBR-4  message type
    f[6] = now                                    # OBR-6  draw time
    f[7] = now                                    # OBR-7  analysis time
    f[13] = "Routine CBC"                         # OBR-13 clinical info
    f[14] = now                                   # OBR-14 received time
    f[24] = "HM"                                  # OBR-24 Hematology
    f[32] = "Tester"                              # OBR-32 operator
    return "|".join(f)


def build_oru(sample_id, qc=False):
    now = datetime.now().strftime("%Y%m%d%H%M%S")
    proc = "Q" if qc else "P"
    segs = [
        rf"MSH|^~\&|BC-5150|Mindray|||{now}||ORU^R01|{sample_id}|{proc}|2.3.1||||||UNICODE",
        r"PID|1||P-00042^^^^MR||Doe^John||19850312000000|Male",
        r"PV1|1|Medicine|Hema^^BN1|||||||||||||||||Self",
        build_obr(sample_id, now),
        r"OBX|1|IS|08001^Take Mode^99MRC||O||||||F",
        r"OBX|2|IS|08002^Blood Mode^99MRC||W||||||F",
        r"OBX|3|IS|08003^Test Mode^99MRC||CBC+5DIFF||||||F",
        r"OBX|4|IS|01002^Ref Group^99MRC||Common||||||F",
        r"OBX|5|NM|30525-0^Age^LN||41|yr|||||F",
    ]
    if qc:
        segs.append(r"OBX|6|IS|05001^Qc Level^99MRC||M||||||F")

    n = len(segs)
    for code, name, sysname, value, unit, ref, flag in PARAMS:
        n += 1
        segs.append(
            rf"OBX|{n}|NM|{code}^{name}^{sysname}||{value}|{unit}|{ref}|{flag}|||F")
    for code, name, value in ALERTS:
        n += 1
        segs.append(rf"OBX|{n}|IS|{code}^{name}^99MRC||{value}||||||F")
    # Histogram payloads — the bridge must discard these, not store them.
    n += 1
    segs.append(rf"OBX|{n}|NM|15004^WBC Histogram. Meta Length^99MRC||1||||||F")
    n += 1
    segs.append(rf"OBX|{n}|ED|15000^WBC Histogram. Binary^99MRC||"
                rf"^Application^Octer-stream^Base64^{'A'*512}==||||||F")
    return "\r".join(segs) + "\r"


def build_orm(sample_id):
    now = datetime.now().strftime("%Y%m%d%H%M%S")
    return (rf"MSH|^~\&|BC-5150|Mindray|||{now}||ORM^O01|{now}|P|2.3.1"
            rf"||||||UNICODE" "\r"
            rf"ORC|RF||{sample_id}||IP" "\r")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5100)
    ap.add_argument("--sample", default=None)
    ap.add_argument("--qc", action="store_true")
    ap.add_argument("--worklist", action="store_true")
    args = ap.parse_args()

    sample_id = args.sample or datetime.now().strftime("S%H%M%S")
    if args.worklist:
        message, label = build_orm(sample_id), "worklist query"
    else:
        message = build_oru(sample_id, qc=args.qc)
        label = "QC run" if args.qc else "sample"

    with socket.create_connection((args.host, args.port), timeout=15) as sock:
        sock.sendall(SB + message.encode("utf-8") + EB + CR)
        print(f"Sent {label} {sample_id} ({len(message)} bytes)")
        reply = sock.recv(8192)
        print("Reply from bridge:")
        print(reply.decode("utf-8", "replace")
              .replace("\x0b", "").replace("\x1c", "").replace("\r", "\n"))


if __name__ == "__main__":
    main()
