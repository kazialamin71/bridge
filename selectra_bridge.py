#!/usr/bin/env python3
"""
ASTM bridge:  ELITech Selectra Pro M  ->  Odoo 19

Implements the two ASTM layers the Selectra speaks on its LIS port:

  * E1381 (low level)  ENQ / ACK / NAK / EOT handshake, framed text
                       <STX> FN text <ETX|ETB> C1 C2 <CR><LF>, mod-256 checksum
  * E1394 (records)    H / P / O / R / C / Q / L records

One transmission (ENQ ... EOT) can carry several patients and samples. Each
O (order) record becomes ONE lab.result in Odoo, with its R (result) records
as lines, pushed through the same lab.result.ingest_payload() the BC-5150 and
FAB120 bridges use, so results land in Laboratory -> Analyzer Results.

Transport (config `mode`):
  serial      Selectra RS-232 -> this machine's COM / USB-serial port
              (needs: pip install pyserial)
  tcp_client  dial a serial-to-Ethernet converter or LIS software, e.g.
              192.168.3.190:<port>
  tcp_server  wait for the converter / LIS software to dial us

Run:      python3 selectra_bridge.py --config config.selectra.ini
Dump:     python3 selectra_bridge.py --config config.selectra.ini --dump
Test:     python3 simulate_selectra.py --port 5300
"""

import argparse
import configparser
import json
import logging
import os
import socket
import time
import urllib.request
from datetime import datetime, timedelta, timezone

LOG = logging.getLogger("selectra")

ENQ, ACK, NAK, EOT, STX, ETX, ETB = 0x05, 0x06, 0x15, 0x04, 0x02, 0x03, 0x17
LF = 0x0A

# E1381 section 6.5.2: the receiver waits at most 30 s for the next frame.
FRAME_TIMEOUT = 30

CFG = {}
_capture = {"fh": None}


def capture(data):
    """--capture FILE: keep every byte the analyzer sends, framing included."""
    if _capture["fh"] and data:
        _capture["fh"].write(data)
        _capture["fh"].flush()


# ======================================================================
# Transports — everything below only needs read(n) and write(bytes)
# ======================================================================
class SocketLink:
    """Makes a TCP socket look like a serial port (read(1) / write)."""

    def __init__(self, sock):
        self.sock = sock

    def settimeout(self, seconds):
        self.sock.settimeout(seconds)

    def read(self, n=1):
        try:
            data = self.sock.recv(n)
        except socket.timeout:
            return b""
        if not data:
            raise ConnectionError("peer closed the connection")
        capture(data)
        return data

    def write(self, data):
        self.sock.sendall(data)


class SerialLink:
    def __init__(self, ser):
        self.ser = ser

    def settimeout(self, seconds):
        self.ser.timeout = seconds

    def read(self, n=1):
        data = self.ser.read(n)
        capture(data)
        return data

    def write(self, data):
        self.ser.write(data)


# ======================================================================
# E1381 low level — receive one transmission (ENQ ... EOT)
# ======================================================================
def receive_transmission(link, idle_timeout=None, enq_seen=False):
    """Wait for ENQ, collect frames until EOT. Returns the message text
    (records separated by CR), or None if nothing / an aborted transfer.
    enq_seen: the ENQ was already read (line contention while we sent)."""
    if not enq_seen:
        link.settimeout(idle_timeout)
        b = link.read(1)
        if not b:
            return None
        if b[0] != ENQ:
            LOG.debug("Ignoring stray byte 0x%02X while idle", b[0])
            return None
    link.write(bytes([ACK]))
    link.settimeout(FRAME_TIMEOUT)

    text = bytearray()
    last_fn = None
    while True:
        b = link.read(1)
        if not b:
            LOG.warning("Timeout during transmission, discarding")
            return None
        if b[0] == EOT:
            return text.decode(CFG.get("encoding", "latin-1"), "replace")
        if b[0] == ENQ:                     # sender restarted the session
            link.write(bytes([ACK]))
            text.clear()
            last_fn = None
            continue
        if b[0] != STX:
            continue

        # Frame body: FN text ETX|ETB C1 C2 CR LF
        body = bytearray()
        while True:
            c = link.read(1)
            if not c:
                break
            body += c
            if c[0] in (ETX, ETB):
                break
        if not body or body[-1] not in (ETX, ETB):
            link.write(bytes([NAK]))
            continue
        trailer = bytearray()
        while len(trailer) < 4:              # C1 C2 CR LF
            c = link.read(1)
            if not c:
                break
            trailer += c
            if c[0] == LF:
                break

        received = trailer[:2].decode("ascii", "ignore").upper()
        calculated = f"{sum(body) % 256:02X}"
        if received != calculated:
            LOG.warning("Checksum mismatch (got %s, expected %s) — NAK",
                        received, calculated)
            link.write(bytes([NAK]))
            continue

        fn = body[0]
        if fn == last_fn:
            # Our ACK was lost and the sender repeated the frame.
            LOG.debug("Duplicate frame %s ignored", chr(fn))
        else:
            text += body[1:-1]               # drop FN and ETX/ETB
            last_fn = fn
        link.write(bytes([ACK]))


# ======================================================================
# E1394 record parsing
# ======================================================================
def field(parts, idx):
    return parts[idx] if len(parts) > idx else ""


def astm_datetime(value):
    """YYYYMMDD[HHMM[SS]] local analyzer time -> 'YYYY-MM-DD HH:MM:SS' UTC."""
    value = (value or "").strip()
    for fmt, size in (("%Y%m%d%H%M%S", 14), ("%Y%m%d%H%M", 12), ("%Y%m%d", 8)):
        if len(value) >= size:
            try:
                local = datetime.strptime(value[:size], fmt)
            except ValueError:
                continue
            offset = float(CFG.get("analyzer_utc_offset", 0))
            return (local - timedelta(hours=offset)).strftime("%Y-%m-%d %H:%M:%S")
    return None


def now_utc():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def age_from_dob(dob):
    try:
        born = datetime.strptime(dob[:8], "%Y%m%d")
    except ValueError:
        return ""
    today = datetime.now()
    years = today.year - born.year - ((today.month, today.day) < (born.month, born.day))
    return str(years)


def parse_astm(text):
    """Return one payload dict (lab.result shape) per O record."""
    fd, cd = "|", "^"
    header = {"instrument": CFG.get("instrument_name", "Selectra Pro M"),
              "msg_time": None}
    patient = {}
    payloads = []
    current = None

    records = [r for r in text.replace("\n", "\r").split("\r") if r.strip()]
    for rec in records:
        rtype = rec[0].upper()
        if rtype == "H" and len(rec) >= 5:
            fd, cd = rec[1], rec[3]
            parts = rec.split(fd)
            # H|\^&|||SenderName^...|...|...|||||P|1|YYYYMMDDHHMMSS
            sender = field(parts, 4).split(cd)[0].strip()
            if sender:
                header["instrument"] = sender
            header["msg_time"] = astm_datetime(field(parts, 13))
            # One transmission can hold several messages (e.g. worklist
            # queries, then results): a new H starts a new patient/order.
            patient, current = {}, None
            continue

        parts = rec.split(fd)
        if rtype == "P":
            name = [x.strip() for x in field(parts, 5).split(cd)]
            last = name[0] if name else ""
            first = name[1] if len(name) > 1 else ""
            dob = field(parts, 7).strip()
            patient = {
                "patient_ref": (field(parts, 2) or field(parts, 3)
                                or field(parts, 4)).split(cd)[0].strip(),
                "patient_name": " ".join(x for x in (first, last) if x),
                "sex": field(parts, 8).strip(),
                "age": age_from_dob(dob) if dob else "",
                "age_unit": "Y" if dob else "",
                "department": field(parts, 25).strip(),
            }
            current = None
        elif rtype == "O":
            sample_id = (field(parts, 2) or field(parts, 3)).split(cd)[0].strip()
            action = field(parts, 11).strip().upper()   # O-12 action code
            priority = field(parts, 5).strip().upper()  # O-6 priority (S = stat)
            # Reagent blanks / calibrators come with O-3 empty and the
            # name in O-4 (O|1||BLANK||...): not patient samples.
            is_cal = not field(parts, 2).strip() and \
                sample_id.upper().startswith(("BLANK", "ELICAL", "CAL", "STD"))
            current = {
                **patient,
                "sample_id": sample_id,
                "run_date": astm_datetime(field(parts, 6)),  # O-7 collected
                "instrument": header["instrument"],
                "record_type": "qc" if action == "Q" else (
                    "calibration" if is_cal else "sample"),
                "is_qc": action == "Q",
                "remark": "STAT" if priority == "S" else "",
                "lines": [],
            }
            payloads.append(current)
        elif rtype == "R":
            if current is None:              # R without an O: make one up
                current = {**patient, "sample_id": "", "run_date": None,
                           "instrument": header["instrument"],
                           "record_type": "sample", "is_qc": False,
                           "remark": "", "lines": []}
                payloads.append(current)
            # R-9 status "I" = still running in the instrument (value is
            # "BUSY"); ELITech sends these as progress reports, not results.
            if field(parts, 8).strip().upper() == "I" or \
                    field(parts, 3).strip().upper() == "BUSY":
                continue
            test = field(parts, 2).split(cd)
            code = (test[3] if len(test) > 3 else test[-1]).strip()
            name = (test[4] if len(test) > 4 else "").strip() or code
            value = field(parts, 3).split(cd)[0].strip()
            current["lines"].append({
                "code": code,
                "name": name,
                "value": value,
                "unit": field(parts, 4).strip(),
                "ref_range": _ref_range(field(parts, 5), cd),
                # R-7 may carry '>^X' (above range, flagged): keep the flag
                "abnormal_flag": field(parts, 6).split(cd)[0].strip(),
                "value_type": "NM" if _is_number(value) else "ST",
                "status": field(parts, 8).strip(),
                "kind": "parameter",
            })
            if field(parts, 10).strip():
                current["operator"] = field(parts, 10).strip()
            done = astm_datetime(field(parts, 12))       # R-13 completed
            if done and not current.get("result_time"):
                current["result_time"] = done
        elif rtype == "C" and current is not None:
            text3 = field(parts, 3)
            # Selectra sends M01 (final absorbance) and M02 (reaction curve)
            # after every R — measurement data, not a comment.
            if text3[:1] == "M" and text3[1:3].isdigit():
                continue
            comment = text3.replace(cd, " ").strip()
            if comment:
                current["remark"] = "\n".join(
                    x for x in (current.get("remark"), comment) if x)
        elif rtype == "Q":
            LOG.info("Host query received (worklist request)")

    for p in payloads:
        # Prefer the time the result was completed; fall back to collection
        # time, the header timestamp, and finally "now".
        p["run_date"] = (p.pop("result_time", None) or p.get("run_date")
                         or header["msg_time"] or now_utc())
        if not p["sample_id"]:
            p["sample_id"] = "NOSAMPLE-" + p["run_date"].replace(" ", "_")
        p["raw_message"] = text
    return [p for p in payloads if p["lines"]]


def _ref_range(value, cd):
    """'70-110' stays; Selectra's '^0^190' (component form) -> '0-190'."""
    value = value.strip()
    if cd in value:
        parts = [x.strip() for x in value.split(cd) if x.strip()]
        return "-".join(parts)
    return value


def _is_number(value):
    try:
        float(value)
        return True
    except ValueError:
        return False


# ======================================================================
# Odoo JSON-RPC client — same contract as mllp_bridge.py / fab120_bridge.py
# ======================================================================
_session = {"uid": None}


def _rpc(url, body):
    req = urllib.request.Request(
        url, data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def odoo_login():
    url = CFG["odoo_url"].rstrip("/") + "/jsonrpc"
    data = _rpc(url, {
        "jsonrpc": "2.0", "method": "call",
        "params": {"service": "common", "method": "login",
                   "args": [CFG["odoo_db"], CFG["odoo_username"],
                            CFG["odoo_password"]]},
        "id": 1})
    uid = data.get("result")
    if not uid:
        raise RuntimeError("Odoo login failed — check db / user / API key")
    _session["uid"] = uid
    LOG.info("Logged into Odoo as uid=%s", uid)
    return uid


def odoo_call(model, method, args, kwargs=None):
    url = CFG["odoo_url"].rstrip("/") + "/jsonrpc"
    data = _rpc(url, {
        "jsonrpc": "2.0", "method": "call",
        "params": {"service": "object", "method": "execute_kw",
                   "args": [CFG["odoo_db"], _session["uid"],
                            CFG["odoo_password"], model, method,
                            args, kwargs or {}]},
        "id": 1})
    if "error" in data:
        raise RuntimeError(json.dumps(data["error"].get("data", data["error"])))
    return data["result"]


def send_to_odoo(payload):
    if _session["uid"] is None:
        odoo_login()
    try:
        return odoo_call("lab.result", "ingest_payload", [payload])
    except Exception:
        odoo_login()   # session may have expired; retry once
        return odoo_call("lab.result", "ingest_payload", [payload])


def spool(payload, reason):
    """Odoo unreachable -> write to disk; replay_spool.py sends it later."""
    folder = CFG.get("spool_dir", "./spool_selectra")
    os.makedirs(folder, exist_ok=True)
    name = f"{payload['sample_id']}_{payload['run_date']}".replace(":", "")
    name = "".join(c for c in name if c.isalnum() or c in "-_.") + ".json"
    with open(os.path.join(folder, name), "w", encoding="utf-8") as fh:
        json.dump({"error": reason, "payload": payload}, fh, indent=2)
    LOG.error("Spooled to %s/%s (%s)", folder, name, reason)


# ======================================================================
# Session loop
# ======================================================================
def handle_message(raw, dump=False):
    LOG.info("Received transmission (%d bytes)", len(raw))
    LOG.debug("RAW>>>\n%s", raw.replace("\r", "\n"))
    if dump:
        print(raw.replace("\r", "\n"), flush=True)
        return
    payloads = parse_astm(raw)
    if not payloads:
        LOG.info("No results in this transmission")
        return
    for payload in payloads:
        LOG.info("%s %s — %d result(s)", payload["record_type"].upper(),
                 payload["sample_id"], len(payload["lines"]))
        if payload["is_qc"] and CFG.get("store_qc", "true").lower() \
                not in ("1", "true", "yes"):
            LOG.info("QC storage disabled — discarded")
            continue
        try:
            result = send_to_odoo(payload)
            LOG.info("Odoo: %s (id=%s)", result.get("status"), result.get("id"))
        except Exception as exc:
            spool(payload, str(exc))


def take_result_requests():
    """Host -> analyzer result requests dropped as files in outbox_dir
    (one sample ID per line, optionally 'ID|status'). Returns
    [(sample_id, status)] and moves the files to outbox_dir/sent."""
    folder = CFG.get("outbox_dir", "./outbox")
    if not os.path.isdir(folder):
        return []
    requests = []
    for name in sorted(os.listdir(folder)):
        path = os.path.join(folder, name)
        if not name.endswith(".req") or not os.path.isfile(path):
            continue
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                sid, _, status = line.strip().partition("|")
                if sid:
                    requests.append((sid.strip(), (status or "F").strip()))
        os.makedirs(os.path.join(folder, "sent"), exist_ok=True)
        os.replace(path, os.path.join(folder, "sent", name))
    return requests


def serve_link(link, dump):
    """Receive transmissions on an open link until it drops, answering the
    analyzer's worklist queries and sending our result requests in between."""
    answering = not dump and CFG.get("answer_queries", "true").lower() \
        in ("1", "true", "yes")
    pending = []          # analyzer queries still to answer
    outgoing = []         # our result requests still to send
    raw = None
    while True:
        if raw is None:
            # short idle timeout so queued requests go out promptly
            raw = receive_transmission(link, idle_timeout=2)
        if raw:
            handle_message(raw, dump)
            if answering:
                pending += [q for q in query_sample_ids(raw) if q not in pending]
        raw = None
        if not dump:
            outgoing += take_result_requests()
        if not pending and not outgoing:
            continue
        messages = [build_no_orders(q) for q in pending] + \
                   [build_result_query(sid, st) for sid, st in outgoing]
        status = send_transmission(link, messages)
        if status == "contention":
            # E1381 8.2.7: the instrument wins a collision. Take its data
            # first, then send again (pending/outgoing are kept).
            LOG.info("Line contention - receiving the analyzer's data first")
            raw = receive_transmission(link, enq_seen=True)
            continue
        if pending:
            LOG.info("Answered %d host quer%s (%s) with 'no orders': %s",
                     len(pending), "y" if len(pending) == 1 else "ies",
                     ", ".join(pending), status)
        if outgoing:
            LOG.info("Sent result request for %s: %s",
                     ", ".join(f"{sid} (status {st})" for sid, st in outgoing), status)
        pending, outgoing = [], []


# ======================================================================
# Host query replies (LIS2-A Q record -> "no information available")
# ======================================================================
def query_sample_ids(text):
    """Specimen IDs from Q records, e.g. 'Q|1|^42424-69||ALL|...'."""
    ids = []
    fd, cd = "|", "^"
    for rec in text.replace("\n", "\r").split("\r"):
        if rec[:1].upper() == "H" and len(rec) >= 5:
            fd, cd = rec[1], rec[3]
        elif rec[:1].upper() == "Q":
            start = field(rec.split(fd), 2).split(cd)
            sid = (start[1] if len(start) > 1 else start[0]).strip()
            ids.append(sid)
    return ids


def build_no_orders(sample_id):
    """One reply message: we hold no orders for this sample. L-3 = 'I'
    is E1394's 'no information available from last query'."""
    stamp = datetime.now().strftime("%Y%m%d%H%M%S")
    return (f"H|\\^&|||LIS|||||||P|LIS2-A|{stamp}\r"
            f"Q|1|^{sample_id}||ALL||||||||X\r"
            f"L|1|I\r")


def build_result_query(sample_id, status="F"):
    """Host asks the analyzer for a sample's results (E1394 section 12):
    Q-3 starting range = ^sample, Q-5 = ALL tests, Q-13 request status
    (F = final results, R = retransmit previously sent)."""
    stamp = datetime.now().strftime("%Y%m%d%H%M%S")
    return (f"H|\\^&|||LIS|||||||P|LIS2-A|{stamp}\r"
            f"Q|1|^{sample_id}||ALL||||||||{status}\r"
            f"L|1|N\r")


def send_transmission(link, messages):
    """Send messages as the SENDER side of E1381: ENQ, one frame per message
    (split with ETB at 240 chars), EOT.
    Returns "accepted", "interrupted" (receiver asked us to stop),
    "contention" (the analyzer sent ENQ at the same time) or "failed"."""
    link.settimeout(15)
    for attempt in range(3):
        link.write(bytes([ENQ]))
        reply = link.read(1)
        if reply and reply[0] == ACK:
            break
        if reply and reply[0] == ENQ:
            return "contention"
        LOG.warning("Analyzer did not accept ENQ (%r), retrying", reply)
        time.sleep(10)
    else:
        return "failed"

    fn = 1
    for msg in messages:
        data = msg.encode(CFG.get("encoding", "latin-1"))
        chunks = [data[i:i + 240] for i in range(0, len(data), 240)] or [b""]
        for i, chunk in enumerate(chunks):
            term = ETX if i == len(chunks) - 1 else ETB
            body = bytes([0x30 + fn]) + chunk + bytes([term])
            frame = bytes([STX]) + body + f"{sum(body) % 256:02X}".encode() + b"\r\n"
            for _ in range(6):
                link.write(frame)
                reply = link.read(1)
                if reply and reply[0] in (ACK, EOT):
                    break
            else:
                link.write(bytes([EOT]))
                return "failed"
            fn = (fn + 1) % 8
            if reply[0] == EOT:
                # EOT instead of ACK = frame taken, but "please stop, I have
                # data for you" (E1381 8.3.5). The rest were only "no orders".
                link.write(bytes([EOT]))
                return "interrupted"
    link.write(bytes([EOT]))
    return "accepted"


def run_serial(dump):
    try:
        import serial
    except ImportError:
        raise SystemExit("mode=serial needs pyserial:  pip install pyserial")
    from serial.tools import list_ports
    port = CFG.get("serial_port", "/dev/ttyUSB0")
    try:
        ser = serial.Serial(
            port, int(CFG.get("baudrate", 9600)),
            bytesize=int(CFG.get("bytesize", 8)),
            parity=CFG.get("parity", "N").upper()[:1],
            stopbits=float(CFG.get("stopbits", 1)))
    except serial.SerialException as exc:
        ports = ", ".join(p.device for p in list_ports.comports()) or "none"
        hint = ("another program (probably the ELITech software) already has "
                "it open — the bridge needs the OTHER end of the Host link"
                if "denied" in str(exc).lower() or "PermissionError" in str(exc)
                else "that port does not exist on this computer")
        raise SystemExit(f"Cannot open {port}: {hint}.\n"
                         f"Ports on this computer: {ports}\n"
                         f"Set serial_port in the config file.")
    LOG.info("Listening on serial %s @ %s baud", port, ser.baudrate)
    serve_link(SerialLink(ser), dump)


def run_tcp_client(dump):
    host = CFG.get("analyzer_host", "")
    port = int(CFG.get("analyzer_port", 4001))
    delay = float(CFG.get("reconnect_delay", 5))
    if not host:
        raise SystemExit("mode=tcp_client needs analyzer_host in the config")
    while True:
        try:
            LOG.info("Dialling %s:%s ...", host, port)
            with socket.create_connection((host, port), timeout=15) as sock:
                enable_keepalive(sock)
                LOG.info("Connected to %s:%s", host, port)
                serve_link(SocketLink(sock), dump)
        except KeyboardInterrupt:
            raise
        except Exception as exc:
            LOG.error("Link lost: %s", exc)
        LOG.info("Redialling in %.0fs", delay)
        time.sleep(delay)


def write_status(connected, peer=""):
    """outbox_dir/status.json tells Odoo whether the analyzer is on the
    line, so the Pull form can say so at once instead of timing out."""
    folder = CFG.get("outbox_dir", "./outbox")
    try:
        os.makedirs(folder, exist_ok=True)
        path = os.path.join(folder, "status.json")
        with open(path + ".tmp", "w", encoding="utf-8") as fh:
            json.dump({"connected": connected, "peer": peer,
                       "since": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                       "pid": os.getpid()}, fh)
        os.replace(path + ".tmp", path)
    except OSError as exc:
        LOG.warning("Could not write status file: %s", exc)


def enable_keepalive(sock, idle=60, interval=10, count=3):
    """Let the OS probe an idle link so a dead analyzer PC (restarted,
    unplugged) is noticed within ~1.5 minutes instead of never."""
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    idle_opt = getattr(socket, "TCP_KEEPIDLE", None) or getattr(socket, "TCP_KEEPALIVE", None)
    for opt, value in ((idle_opt, idle),
                       (getattr(socket, "TCP_KEEPINTVL", None), interval),
                       (getattr(socket, "TCP_KEEPCNT", None), count)):
        if opt is not None:
            try:
                sock.setsockopt(socket.IPPROTO_TCP, opt, value)
            except OSError:
                pass


def run_tcp_server(dump):
    """Accept the analyzer's connection. A NEW connection always replaces the
    current one: if the analyzer PC restarted, the old link is dead even if
    it still looks open, and the analyzer must not be left waiting."""
    import threading

    host = CFG.get("listen_host", "0.0.0.0")
    port = int(CFG.get("listen_port", 5300))
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(5)
    LOG.info("Listening for the analyzer on %s:%s", host, port)
    write_status(False)
    current = {"sock": None}
    lock = threading.Lock()

    def serve(sock, addr):
        try:
            serve_link(SocketLink(sock), dump)
        except Exception as exc:
            LOG.info("Analyzer %s disconnected (%s)", addr[0], exc)
        finally:
            sock.close()
            with lock:
                if current["sock"] is sock:
                    current["sock"] = None
                    write_status(False, addr[0])

    while True:
        sock, addr = srv.accept()
        enable_keepalive(sock)
        with lock:
            old, current["sock"] = current["sock"], sock
        if old is not None:
            LOG.info("New connection from %s replaces the previous one", addr[0])
            try:
                old.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        LOG.info("Analyzer connected from %s", addr[0])
        write_status(True, addr[0])
        threading.Thread(target=serve, args=(sock, addr), daemon=True).start()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="config.selectra.ini")
    ap.add_argument("--dump", action="store_true",
                    help="only print the raw ASTM text, do not touch Odoo")
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--capture", metavar="FILE",
                    help="append every raw byte received to FILE")
    args = ap.parse_args()
    if args.capture:
        _capture["fh"] = open(args.capture, "ab")

    parser = configparser.ConfigParser(interpolation=None)
    if not parser.read(args.config):
        raise SystemExit(f"Config file not found: {args.config}")
    CFG.update(parser["bridge"])

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(message)s")

    if not args.dump:
        try:
            odoo_login()
        except Exception as exc:
            LOG.warning("Could not reach Odoo at startup (%s). "
                        "Results will be spooled until it comes back.", exc)

    mode = CFG.get("mode", "serial").strip().lower()
    runner = {"serial": run_serial, "tcp_client": run_tcp_client,
              "tcp_server": run_tcp_server}.get(mode)
    if runner is None:
        raise SystemExit(f"Unknown mode {mode!r} (serial|tcp_client|tcp_server)")
    try:
        runner(args.dump)
    except KeyboardInterrupt:
        LOG.info("Stopped")


if __name__ == "__main__":
    main()
