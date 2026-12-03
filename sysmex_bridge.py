#!/usr/bin/env python3
"""
ASTM bridge:  Sysmex XN-L series (XN-550 / 530 / 450 / 350 ...)  ->  Odoo 19

Built to "XN-L series ASTM Host Interface Specifications" Rev 3 (2014-09-08).

Network: the analyzer (IPU) is the TCP CLIENT, this bridge the server. On the
XN: Menu -> Settings -> Output Setting -> Host Computer Connection Settings ->
TCP/IP, "Host IP Address" = this computer, "Port No." = listen_port.

The XN offers two formats on TCP/IP and this bridge accepts both, telling
them apart by the first byte the analyzer sends:
  ASTM1381-95/1394-97   bare records, each ended by CR, message ends with
                        the L record (no ENQ / frames / checksums) - spec 6.4
  ASTM1381-02/1394-97   E1381 framing: ENQ, <STX>FN record<ETX>C1C2<CR><LF>
                        one record per frame, EOT - spec 4.2

Records (E1394): H, P, C, O, R, L from the analyzer, plus Q when "host query"
is on; the bridge answers a Q with "no order" (O-26 = Y) so the analyzer runs
its own default order instead of waiting.

Each O record becomes ONE lab.result in Odoo through lab.result.ingest_payload,
like the other bridges:
  R with a unit / dilution ratio   -> parameter line (WBC, HGB, NEUT% ...)
  R IP messages, Q-flags, action   -> alert line, value T when flagged (A)
  messages, Positive_/Error_
  R SCAT_* / DIST_* (graphs)       -> skipped

The E1381 layer, Odoo client and spooling are shared with selectra_bridge.py.

Run:      python3 sysmex_bridge.py --config config.sysmex.ini
Dump:     python3 sysmex_bridge.py --config config.sysmex.ini --dump
Test:     python3 simulate_sysmex.py --port 6000            (raw -95 mode)
          python3 simulate_sysmex.py --port 6000 --e1381    (-02 mode)
"""

import argparse
import configparser
import logging
import socket
import threading
from datetime import datetime

import selectra_bridge as astm
from selectra_bridge import CFG, field

LOG = logging.getLogger("sysmex")

ENQ, CR = 0x05, 0x0D


# ======================================================================
# E1394 record parsing (XN-L field layout)
# ======================================================================
def split_records(text):
    return [r for r in text.replace("\n", "\r").split("\r") if r.strip()]


def parse_xn(text):
    """Return one payload dict (lab.result shape) per O record."""
    fd, cd = "|", "^"
    instrument = CFG.get("instrument_name", "Sysmex XN-550")
    patient, current, payloads = {}, None, []

    for rec in split_records(text):
        rtype = rec[0].upper()
        if rtype == "H" and len(rec) >= 5:
            fd, cd = rec[1], rec[3]
            # H|\^&|||XN-550^00-01^11001^^^^12345678||||||||E1394-97
            sender = field(rec.split(fd), 4).split(cd)
            if sender[0].strip():
                instrument = "Sysmex " + sender[0].strip()
            patient, current = {}, None
            continue

        parts = rec.split(fd)
        if rtype == "P":
            # P|1|||PatientID|^First^Last||YYYYMMDD|M|||||^Doctor||...||^^^Ward
            name = [x.strip() for x in field(parts, 5).split(cd)]
            dob = field(parts, 7).strip()
            patient = {
                "patient_ref": field(parts, 4).strip(),
                "patient_name": " ".join(x for x in name if x),
                "sex": field(parts, 8).strip(),
                "age": astm.age_from_dob(dob) if dob else "",
                "age_unit": "Y" if dob else "",
                "department": field(parts, 25).replace(cd, " ").strip(),
            }
            current = None
        elif rtype == "O":
            # O-4 instrument specimen ID: adaptor^position^  SAMPLE-ID^attribute
            # (sample ID right-aligned, space padded to 22)
            spec = field(parts, 3).split(cd)
            sample_id = (spec[2] if len(spec) > 2 else spec[0]).strip()
            attribute = (spec[3] if len(spec) > 3 else "").strip().upper()
            action = field(parts, 11).strip().upper()       # N / A / Q
            report_type = field(parts, 25).strip().upper()  # F / I (repeat)
            is_qc = action == "Q" or sample_id.upper().startswith("QC")
            if is_qc and sample_id.isdigit():
                sample_id = "QC-FILE-" + sample_id          # manual QC output
            notes = []
            if sample_id.upper().startswith("ERR") or attribute == "A":
                notes.append("Barcode not read - number assigned by analyzer")
            if action == "A":
                notes.append("Rerun / reflex")
            if report_type == "I":
                notes.append("Repeat analysis")
            current = {
                **patient,
                "sample_id": sample_id,
                "run_date": None,
                "instrument": instrument,
                "record_type": "qc" if is_qc else "sample",
                "is_qc": is_qc,
                "test_mode": _test_mode(field(parts, 4), cd),
                "remark": "\n".join(notes),
                "lines": [],
            }
            payloads.append(current)
        elif rtype == "R":
            if current is None:
                current = {**patient, "sample_id": "", "run_date": None,
                           "instrument": instrument, "record_type": "sample",
                           "is_qc": False, "remark": "", "lines": []}
                payloads.append(current)
            line = _result_line(parts, cd)
            if line:
                current["lines"].append(line)
            done = astm.astm_datetime(field(parts, 12))       # R-13 completed
            if done and not current["run_date"]:
                current["run_date"] = done
        elif rtype == "C" and current is not None:
            comment = field(parts, 3).replace(cd, " ").strip()
            if comment:
                current["remark"] = "\n".join(
                    x for x in (current.get("remark"), comment) if x)

    for p in payloads:
        p["run_date"] = p["run_date"] or astm.now_utc()
        if not p["sample_id"]:
            p["sample_id"] = "NOSAMPLE-" + p["run_date"].replace(" ", "_")
        p["raw_message"] = text
    return [p for p in payloads if p["lines"]]


def _test_mode(param_field, cd):
    """O-5 lists the ordered parameters: CBC alone or CBC+DIFF / RET."""
    names = {x.split(cd)[-1].strip().upper() for x in param_field.split("\\")}
    mode = "CBC"
    if names & {"NEUT%", "NEUT#", "LYMPH%", "WBC-BF"}:
        mode += "+DIFF"
    if names & {"RET%", "RET#"}:
        mode += "+RET"
    return mode if names - {""} else ""


def _result_line(parts, cd):
    """R|seq|^^^^PARAM^dilution^^^ext|value|unit||flag||status||||YYYYMMDDHHMMSS"""
    test = field(parts, 2).split(cd)
    name = (test[4] if len(test) > 4 else test[-1]).strip()
    if not name or name.upper().startswith(("SCAT_", "DIST_")):
        return None                       # scattergram / histogram data
    dilution = (test[5] if len(test) > 5 else "").strip()
    value = field(parts, 3).strip()
    unit = field(parts, 4).strip()
    flag = field(parts, 6).strip()
    if unit or dilution:
        return {
            "code": name,
            "name": name,
            "value": value,               # "----" error, "++++" out of range
            "unit": unit,
            "ref_range": "",
            "abnormal_flag": flag,        # L H > N A W LL HH
            "value_type": "NM" if astm._is_number(value) else "ST",
            "status": field(parts, 8).strip(),
            "kind": "parameter",
        }
    # IP message / Q-flag (value = grade 0-300) / action message / judgment
    return {
        "code": name,
        "name": f"{name} ({value})" if value else name,
        "value": "T" if flag == "A" else "F",
        "unit": "",
        "ref_range": "",
        "abnormal_flag": flag,
        "value_type": "ST",
        "status": field(parts, 8).strip(),
        "kind": "flag",
    }


# ======================================================================
# Host query -> "no order" reply (spec 5.2.2)
# ======================================================================
def query_specimens(text):
    """Q-3 of each Q record exactly as sent ('2^1^   1234567890^B')."""
    fd, out = "|", []
    for rec in split_records(text):
        if rec[:1].upper() == "H" and len(rec) >= 5:
            fd = rec[1]
        elif rec[:1].upper() == "Q":
            out.append(field(rec.split(fd), 2))
    return out


def build_no_order(specimen):
    """Records answering one query: no order -> analyzer's default order.
    O-3 echoes the query key, O-7 order time, O-26 report type Y."""
    stamp = datetime.now().strftime("%Y%m%d%H%M%S")
    order = ["O", "1", specimen] + [""] * 23
    order[6], order[25] = stamp, "Y"
    return ["H|\\^&|||||||||||E1394-97\r", "P|1\r",
            "|".join(order) + "\r", "L|1|N\r"]


# ======================================================================
# Session handling
# ======================================================================
def handle_message(raw, dump):
    """Push results to Odoo; return reply records for any queries."""
    LOG.info("Received message (%d bytes)", len(raw))
    LOG.debug("RAW>>>\n%s", raw.replace("\r", "\n"))
    if dump:
        print(raw.replace("\r", "\n"), flush=True)
        return []
    for payload in parse_xn(raw):
        flags = sum(1 for l in payload["lines"]
                    if l["kind"] == "flag" and l["value"] == "T")
        LOG.info("%s %s - %d line(s), %d flag(s) on", payload["record_type"].upper(),
                 payload["sample_id"], len(payload["lines"]), flags)
        if payload["is_qc"] and CFG.get("store_qc", "true").lower() \
                not in ("1", "true", "yes"):
            LOG.info("QC storage disabled - discarded")
            continue
        try:
            result = astm.send_to_odoo(payload)
            LOG.info("Odoo: %s (id=%s)", result.get("status"), result.get("id"))
        except Exception as exc:
            astm.spool(payload, str(exc))
    if CFG.get("answer_queries", "true").lower() not in ("1", "true", "yes"):
        return []
    replies = []
    for spec in query_specimens(raw):
        LOG.info("Query for %s - answering 'no order'", spec.strip())
        replies.append(build_no_order(spec))
    return replies


def serve_link(sock, dump):
    """Read messages until the analyzer disconnects. The first byte of each
    message tells the format: ENQ = E1381 (-02 mode), else bare records."""
    link = astm.SocketLink(sock)
    link.settimeout(None)
    buf = bytearray()
    encoding = CFG.get("encoding", "latin-1")
    while True:
        data = link.read(4096)
        if not data:
            continue
        if not buf and data[0] == ENQ:
            # E1381: the sender waits for our ACK, so nothing follows the ENQ
            raw = astm.receive_transmission(link, enq_seen=True)
            link.settimeout(None)
            if raw:
                send_e1381(link, handle_message(raw, dump))
                link.settimeout(None)
            continue
        buf += data
        # bare records: a message is complete once its L record has its CR
        while True:
            end = _message_end(buf)
            if end is None:
                break
            raw = bytes(c for c in buf[:end] if c >= 0x20 or c == CR)
            del buf[:end]
            replies = handle_message(raw.decode(encoding, "replace"), dump)
            for records in replies:
                sock.sendall("".join(records).encode(encoding))
                LOG.info("Sent 'no order' reply")


def _message_end(buf):
    """Index just past the CR closing an L record, or None."""
    start = 0
    while True:
        cr = buf.find(b"\r", start)
        if cr < 0:
            return None
        line = buf[start:cr].lstrip(b"\n\x02")
        if line[:2] in (b"L|", b"l|") or line == b"L":
            return cr + 1
        start = cr + 1


def send_e1381(link, replies):
    """One frame per record (spec 4.2.3: records never share a frame)."""
    for records in replies:
        for attempt in range(2):
            status = astm.send_transmission(link, records)
            if status != "contention":
                break
            # spec 4.2.2: the host yields; take the analyzer's message first
            raw = astm.receive_transmission(link, enq_seen=True)
            if raw:
                handle_message(raw, False)
        LOG.info("Sent 'no order' reply: %s", status)


def run_tcp_server(dump):
    """Accept the analyzer. A new connection replaces the old one: after an
    analyzer restart the old socket is dead even if it still looks open."""
    host = CFG.get("listen_host", "0.0.0.0")
    port = int(CFG.get("listen_port", 6000))
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(5)
    LOG.info("Listening for the Sysmex on %s:%s", host, port)
    astm.write_status(False)
    current = {"sock": None}
    lock = threading.Lock()

    def serve(sock, addr):
        try:
            serve_link(sock, dump)
        except Exception as exc:
            LOG.info("Analyzer %s disconnected (%s)", addr[0], exc)
        finally:
            sock.close()
            with lock:
                if current["sock"] is sock:
                    current["sock"] = None
                    astm.write_status(False, addr[0])

    while True:
        sock, addr = srv.accept()
        astm.enable_keepalive(sock)
        with lock:
            old, current["sock"] = current["sock"], sock
        if old is not None:
            LOG.info("New connection from %s replaces the previous one", addr[0])
            try:
                old.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        LOG.info("Analyzer connected from %s", addr[0])
        astm.write_status(True, addr[0])
        threading.Thread(target=serve, args=(sock, addr), daemon=True).start()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="config.sysmex.ini")
    ap.add_argument("--dump", action="store_true",
                    help="only print the raw ASTM text, do not touch Odoo")
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--capture", metavar="FILE",
                    help="append every raw byte received to FILE")
    args = ap.parse_args()
    if args.capture:
        astm._capture["fh"] = open(args.capture, "ab")

    parser = configparser.ConfigParser(interpolation=None)
    if not parser.read(args.config):
        raise SystemExit(f"Config file not found: {args.config}")
    CFG.update(parser["bridge"])
    CFG.setdefault("spool_dir", "./spool_sysmex")
    CFG.setdefault("outbox_dir", "./outbox_sysmex")

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(message)s")

    if not args.dump:
        try:
            astm.odoo_login()
        except Exception as exc:
            LOG.warning("Could not reach Odoo at startup (%s). "
                        "Results will be spooled until it comes back.", exc)
    try:
        run_tcp_server(args.dump)
    except KeyboardInterrupt:
        LOG.info("Stopped")


if __name__ == "__main__":
    main()
