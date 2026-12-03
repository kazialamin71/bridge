#!/usr/bin/env python3
"""
Pretend to be a Sysmex XN-550: connect to sysmex_bridge.py and send one CBC
+DIFF result, the way the XN-L ASTM spec (section 5.3.1 / appendix A) shows.

    python3 simulate_sysmex.py --port 6000                 # ASTM1381-95 (bare)
    python3 simulate_sysmex.py --port 6000 --e1381         # ASTM1381-02 (framed)
    python3 simulate_sysmex.py --port 6000 --query         # host query first
    python3 simulate_sysmex.py --port 6000 --qc
"""
import argparse
import socket
from datetime import datetime

ENQ, ACK, EOT, STX, ETX = 0x05, 0x06, 0x04, 0x02, 0x03

HEADER = "H|\\^&|||XN-550^00-29^11001^^^^12345678||||||||E1394-97"
CBC = [  # parameter, value, unit, flag
    ("WBC", "7.81", "10*3/uL", "N"), ("RBC", "3.62", "10*6/uL", "L"),
    ("HGB", "10.2", "g/dL", "L"), ("HCT", "31.5", "%", "L"),
    ("MCV", "87.0", "fL", "N"), ("MCH", "28.2", "pg", "N"),
    ("MCHC", "32.4", "g/dL", "N"), ("PLT", "245", "10*3/uL", "N"),
    ("RDW-SD", "42.1", "fL", "N"), ("RDW-CV", "13.2", "%", "N"),
    ("PDW", "11.8", "fL", "N"), ("MPV", "10.1", "fL", "N"),
    ("P-LCR", "26.3", "%", "N"), ("PCT", "0.25", "%", "N"),
    ("NEUT#", "4.80", "10*3/uL", "N"), ("LYMPH#", "2.20", "10*3/uL", "N"),
    ("MONO#", "0.55", "10*3/uL", "N"), ("EO#", "0.22", "10*3/uL", "N"),
    ("BASO#", "0.04", "10*3/uL", "N"), ("NEUT%", "61.5", "%", "N"),
    ("LYMPH%", "28.2", "%", "N"), ("MONO%", "7.0", "%", "N"),
    ("EO%", "2.8", "%", "N"), ("BASO%", "0.5", "%", "N"),
    ("IG#", "0.02", "10*3/uL", "N"), ("IG%", "0.3", "%", "N"),
]


def result_records(sample_id, qc):
    now = datetime.now().strftime("%Y%m%d%H%M%S")
    action = "Q" if qc else "N"
    ordered = "\\".join("^^^^" + p for p, *_ in CBC)
    recs = [HEADER,
            "P|1" if qc else "P|1|||PID0042|^Karim^Rahman||19800315|M|||||^Dr.Huq||||||||||||^^^OPD",
            f"O|1||^^{sample_id:>22}^B|{ordered}|||||||{action}||||||||||||||F"]
    seq = 0
    for seq, (param, value, unit, flag) in enumerate(CBC, 1):
        ext = "^^^W" if param == "WBC" else ""
        recs.append(f"R|{seq}|^^^^{param}^1{ext}|{value}|{unit}||{flag}||||||{now}")
    if not qc:
        recs += [
            f"R|{seq + 1}|^^^^Anemia||||A||||||{now}",
            f"R|{seq + 2}|^^^^Blasts?|0||||||||||{now}",
            f"R|{seq + 3}|^^^^Atypical_Lympho?|120|||A||||||{now}",
            f"R|{seq + 4}|^^^^SCAT_WDF|PNG&R&20260511&R&WDF.PNG|||N||||||{now}",
        ]
    recs.append("L|1|N")
    return recs


def query_records(sample_id):
    now = datetime.now().strftime("%Y%m%d%H%M%S")
    return [HEADER, f"Q|1|1^1^{sample_id:>22}^B||||{now}||||||N", "L|1|N"]


def frame(fn, record):
    body = str(fn).encode() + record.encode("latin-1") + b"\r" + bytes([ETX])
    return bytes([STX]) + body + f"{sum(body) % 256:02X}".encode() + b"\r\n"


def send_framed(sock, records):
    sock.sendall(bytes([ENQ]))
    assert sock.recv(1) == bytes([ACK]), "bridge did not ACK the ENQ"
    for i, rec in enumerate(records):
        sock.sendall(frame((i + 1) % 8, rec))
        assert sock.recv(1) == bytes([ACK]), f"bridge did not ACK frame {i + 1}"
    sock.sendall(bytes([EOT]))


def receive_framed(sock):
    """Take the bridge's reply transmission, ACKing everything."""
    assert sock.recv(1) == bytes([ENQ]), "no reply from the bridge"
    sock.sendall(bytes([ACK]))
    text = b""
    while True:
        b = sock.recv(1)
        if b == bytes([EOT]):
            return text.decode()
        line = b + sock.recv(1)
        while not line.endswith(b"\r\n"):
            line += sock.recv(1)
        text += line[2:-5]
        sock.sendall(bytes([ACK]))


def receive_bare(sock):
    text = b""
    while b"\rL|" not in text or not text.endswith(b"\r"):
        text += sock.recv(4096)
    return text.decode()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=6000)
    ap.add_argument("--sample", default="Bill-" + datetime.now().strftime("%H%M%S") + "-01")
    ap.add_argument("--e1381", action="store_true", help="ASTM1381-02 framing")
    ap.add_argument("--query", action="store_true", help="send a host query first")
    ap.add_argument("--qc", action="store_true")
    args = ap.parse_args()

    with socket.create_connection((args.host, args.port), timeout=10) as sock:
        if args.query:
            q = query_records(args.sample)
            if args.e1381:
                send_framed(sock, q)
                reply = receive_framed(sock)
            else:
                sock.sendall("".join(r + "\r" for r in q).encode())
                reply = receive_bare(sock)
            print("Bridge answered the query:\n " + reply.replace("\r", "\n "))
        recs = result_records("QC-000012345678" if args.qc else args.sample, args.qc)
        if args.e1381:
            send_framed(sock, recs)
        else:
            sock.sendall("".join(r + "\r" for r in recs).encode())
        print(f"Sent {len(recs)} records for {args.sample} "
              f"({'1381-02 framed' if args.e1381 else '1381-95 bare'})")


if __name__ == "__main__":
    main()
