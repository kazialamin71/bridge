#!/usr/bin/env python3
"""
Pretend to be a Selectra Pro M: send one ASTM E1381/E1394 transmission to
selectra_bridge.py running in mode=tcp_server.

    python3 simulate_selectra.py --host 127.0.0.1 --port 5300
    python3 simulate_selectra.py --port 5300 --qc
"""
import argparse
import socket
from datetime import datetime

ENQ, ACK, EOT, STX, ETX, ETB = 0x05, 0x06, 0x04, 0x02, 0x03, 0x17
MAX_TEXT = 240   # E1381: at most 240 characters of text per frame


def sample_records(sample_id, qc):
    now = datetime.now().strftime("%Y%m%d%H%M%S")
    action = "Q" if qc else "N"
    return [
        f"H|\\^&|||SELECTRA PRO M^2.1|||||||P|1|{now}",
        "P|1||PID0042||Rahman^Karim||19800315|M",
        f"O|1|{sample_id}||^^^GLU\\^^^CREA\\^^^ALT\\^^^CHOL|R|{now}|||||{action}||||SERUM",
        f"R|1|^^^GLU|142|mg/dL|70-110|H||F||LAB1||{now}|SELECTRA",
        f"R|2|^^^CREA|0.9|mg/dL|0.6-1.3|N||F||LAB1||{now}|SELECTRA",
        f"R|3|^^^ALT|28|U/L|0-41|N||F||LAB1||{now}|SELECTRA",
        f"R|4|^^^CHOL|245|mg/dL|0-200|H||F||LAB1||{now}|SELECTRA",
        "C|1|I|Lipemic sample^^|G",
        "L|1|N",
    ]


def frames(records):
    """Split the message into E1381 frames, one record per frame, and long
    records across ETB frames — the same way the analyzer does."""
    fn = 1
    for rec in records:
        text = rec + "\r"
        chunks = [text[i:i + MAX_TEXT] for i in range(0, len(text), MAX_TEXT)]
        for i, chunk in enumerate(chunks):
            term = ETX if i == len(chunks) - 1 else ETB
            body = bytes([ord(str(fn))]) + chunk.encode("latin-1") + bytes([term])
            checksum = f"{sum(body) % 256:02X}".encode()
            yield bytes([STX]) + body + checksum + b"\r\n"
            fn = (fn + 1) % 8


def expect_ack(sock, what):
    reply = sock.recv(1)
    if reply != bytes([ACK]):
        raise SystemExit(f"Bridge did not ACK {what}: {reply!r}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5300)
    ap.add_argument("--sample", default="S" + datetime.now().strftime("%H%M%S"))
    ap.add_argument("--qc", action="store_true")
    args = ap.parse_args()

    with socket.create_connection((args.host, args.port), timeout=10) as sock:
        sock.sendall(bytes([ENQ]))
        expect_ack(sock, "ENQ")
        count = 0
        for frame in frames(sample_records(args.sample, args.qc)):
            sock.sendall(frame)
            expect_ack(sock, f"frame {count + 1}")
            count += 1
        sock.sendall(bytes([EOT]))
        print(f"Sent sample {args.sample}: {count} frames, all ACKed")


if __name__ == "__main__":
    main()
