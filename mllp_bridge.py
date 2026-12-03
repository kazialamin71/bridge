#!/usr/bin/env python3
"""
HL7 / MLLP bridge:  Mindray BC-5000 / BC-5150  ->  Odoo 19

Implements Mindray doc Z-110-002557-002-2.0 ("BC-5000 & BC-5150 HL7
Communication Protocol V2.0"):

  * MLLP framing            <SB=0x0B> data <EB=0x1C><CR=0x0D>   (spec s.1)
  * ORU^R01 in  / ACK^R01 out                                   (spec s.4.2)
  * ORM^O01 in  / ORR^O02 out  (worklist query, optional)       (spec s.4.2.3)
  * MSH-11 = P (patient sample) or Q (QC data)                  (spec s.5.3)
  * Escape sequences \\F\\ \\S\\ \\T\\ \\R\\ \\E\\ \\.br\\      (spec s.3)
  * UNICODE character set means UTF-8                           (spec s.4.3.1)

Run:      python3 mllp_bridge.py --config config.ini
Test:     python3 simulate_analyzer.py
"""

import argparse
import configparser
import json
import logging
import os
import socket
import socketserver
import time
import urllib.request
from datetime import datetime, timedelta, timezone

LOG = logging.getLogger("bridge")

# --- MLLP framing bytes (spec section 1) ------------------------------
SB = b"\x0b"   # Start Block  <VT>
EB = b"\x1c"   # End Block    <FS>
CR = b"\x0d"   # Carriage Return

CFG = {}

# ======================================================================
# OBX-3 code tables — from spec section 5.8
# ======================================================================

# Non-parameter items: these describe the RUN, not a test result.
# They belong in the header of the record, not in the results grid.
META_CODES = {
    "08001": "take_mode",     # O = open-vial, A = autoloading
    "08002": "mode",          # W = whole blood, P = predilute, ...
    "08003": "test_mode",     # CBC or CBC+5DIFF
    "01002": "ref_group",     # reference group in use
    "01001": "remark",
    "05001": "qc_level",      # L / M / H  (QC messages only)
    "01006": "recheck_flag",
    "30525-0": "age",
}

# Morphology / abnormality alerts. OBX-2 is "IS", value is T or F.
# These are clinically meaningful but are not numeric parameters.
FLAG_CODES = {
    "12011", "12013", "12014", "12015", "12016",
    "34165-1",   # Immature granulocytes?
    "15192-8",   # Atypical lymphocytes?
}


def is_histogram_code(code: str) -> bool:
    """Codes 15000-15299 are histogram / scattergram payloads (spec 5.8).

    These carry Base64 bitmaps that can run to tens of kilobytes. They are
    plotting data, not results, and must never land in a results table.
    Note 15192-8 (Atypical Lymphs?) contains a dash and is NOT one of these.
    """
    return code.isdigit() and 15000 <= int(code) <= 15299


def is_alert_code(code: str) -> bool:
    """12011-12099 are the abnormal-blood-cell alert flags."""
    if code in FLAG_CODES:
        return True
    return code.isdigit() and 12000 <= int(code) <= 12099


# ======================================================================
# HL7 parsing
# ======================================================================
def unescape(text: str) -> str:
    """Reverse the escape sequences defined in spec section 3.

    Without this, a patient remark containing '|' arrives as '\\F\\'.
    """
    if not text or "\\" not in text:
        return text
    for seq, char in (("\\F\\", "|"), ("\\S\\", "^"), ("\\T\\", "&"),
                      ("\\R\\", "~"), ("\\.br\\", "\n"), ("\\E\\", "\\")):
        text = text.replace(seq, char)
    return text


def split_segments(message: str):
    """Segments are separated by <CR>. Tolerate \\r\\n and \\n too."""
    normalised = message.replace("\r\n", "\r").replace("\n", "\r")
    return [s for s in normalised.split("\r") if s.strip()]


def get(parts, index, default=""):
    """Safe field access — HL7 messages routinely stop early."""
    try:
        return parts[index].strip()
    except IndexError:
        return default


def component(value, index, default=""):
    """Fields subdivide on '^'. e.g. 6690-2^WBC^LN"""
    try:
        return value.split("^")[index].strip()
    except (IndexError, AttributeError):
        return default


def parse_ts(value):
    """TS format YYYY[MM[DD[HHMM[SS]]]] -> 'YYYY-MM-DD HH:MM:SS'.

    Odoo stores UTC; the analyzer's clock is normally local time, so we
    subtract analyzer_utc_offset.
    """
    digits = "".join(c for c in (value or "") if c.isdigit())
    dt = None
    for length, fmt in ((14, "%Y%m%d%H%M%S"), (12, "%Y%m%d%H%M"),
                        (8, "%Y%m%d")):
        if len(digits) >= length:
            try:
                dt = datetime.strptime(digits[:length], fmt)
                break
            except ValueError:
                continue
    if dt is None:
        return None

    offset_hours = float(CFG.get("analyzer_utc_offset", 0) or 0)
    if offset_hours:
        dt = dt - timedelta(hours=offset_hours)
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def now_utc():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def message_type(message: str) -> str:
    """Return MSH-9, e.g. 'ORU^R01' or 'ORM^O01'."""
    for segment in split_segments(message):
        if segment.startswith("MSH"):
            return get(segment.split("|"), 8)
    return ""


def parse_oru(message: str) -> dict:
    """Turn one ORU^R01 into the dict Odoo expects.

    Field indices below follow the spec tables. Note that MSH is special:
    its field separator counts as MSH-1, so MSH-n sits at index n-1, while
    every other segment has MSH-n at index n. This is the single most
    common source of off-by-one bugs in hand-written HL7 parsers.
    """
    payload = {
        "sample_id": "", "patient_ref": "", "patient_name": "", "sex": "",
        "run_date": "", "instrument": "", "operator": "",
        "mode": "", "take_mode": "", "test_mode": "", "ref_group": "",
        "age": "", "remark": "", "recheck_flag": "",
        "is_qc": False, "qc_level": "", "department": "", "bed": "",
        "raw_message": message, "lines": [],
    }
    meta = {}

    for segment in split_segments(message):
        parts = segment.split("|")
        seg = parts[0].strip()

        # ---------------- MSH (spec 4.3.1) -------------------------
        if seg == "MSH":
            payload["instrument"] = get(parts, 2)          # MSH-3
            payload["run_date"] = parse_ts(get(parts, 6))  # MSH-7
            # MSH-11: "P" = patient sample, "Q" = QC data.
            payload["is_qc"] = get(parts, 10).upper().startswith("Q")

        # ---------------- PID (spec 4.3.3) -------------------------
        elif seg == "PID":
            # PID-3 "patientID^^^^MR"; in QC messages this is the control lot.
            payload["patient_ref"] = component(get(parts, 3), 0)
            raw_name = get(parts, 5)                       # PID-5, XPN
            family = unescape(component(raw_name, 0))
            given = unescape(component(raw_name, 1))
            payload["patient_name"] = " ".join(x for x in (given, family) if x)
            payload["sex"] = get(parts, 8)                 # PID-8

        # ---------------- PV1 (spec 4.3.4) -------------------------
        elif seg == "PV1":
            payload["department"] = unescape(get(parts, 2))   # PV1-2
            payload["bed"] = component(get(parts, 3), 2)      # PV1-3 bed

        # ---------------- OBR (spec 4.3.5) -------------------------
        elif seg == "OBR":
            payload["sample_id"] = unescape(get(parts, 3))    # OBR-3
            analysis_time = parse_ts(get(parts, 7))           # OBR-7
            if analysis_time:
                payload["run_date"] = analysis_time
            payload["operator"] = unescape(get(parts, 32))    # OBR-32

        # ---------------- OBX (spec 4.3.6) -------------------------
        elif seg == "OBX":
            value_type = get(parts, 2)                     # OBX-2
            identifier = get(parts, 3)                     # OBX-3
            code = component(identifier, 0)
            name = component(identifier, 1) or code
            value = unescape(get(parts, 5))                # OBX-5

            # Some analyzers emit filler OBX rows with no identifier at
            # all (the spec's own example has "OBX|29|IS|||T||||||F").
            if not code or not value:
                continue

            # ED = Encapsulated Data: Base64 histogram/scattergram bitmaps.
            if value_type == "ED" or is_histogram_code(code):
                continue

            if code in META_CODES:
                meta[META_CODES[code]] = value
                if META_CODES[code] == "age":
                    meta["age_unit"] = get(parts, 6)
                continue

            payload["lines"].append({
                "code": code,
                "name": name,
                "value": value,
                "unit": get(parts, 6),                     # OBX-6
                "ref_range": get(parts, 7),                # OBX-7
                # OBX-8: N/A/H/L, possibly combined as "H~A"
                "abnormal_flag": get(parts, 8),
                "value_type": value_type,
                "status": get(parts, 11),                  # OBX-11, "F"
                "kind": "flag" if is_alert_code(code) else "parameter",
            })

    for key, value in meta.items():
        if key in payload or key == "age_unit":
            payload[key] = value

    if not payload["run_date"]:
        payload["run_date"] = now_utc()
    if not payload["instrument"]:
        payload["instrument"] = CFG.get("instrument_name", "BC-5150")
    if not payload["sample_id"]:
        payload["sample_id"] = "NOSAMPLE-" + payload["run_date"].replace(" ", "_")

    return payload


def build_ack(message: str, code: str = "AA", error: str = "") -> bytes:
    """ACK^R01 per spec section 5.2.

    MSA-2 must echo the MSH-10 of the message being acknowledged, and
    MSH-11 must match the processing ID we received (P or Q). Get either
    wrong and the analyzer treats the sample as unsent and may re-queue
    it forever.
    """
    received_id, processing_id = "1", "P"
    for segment in split_segments(message):
        if segment.startswith("MSH"):
            parts = segment.split("|")
            received_id = get(parts, 9, "1")               # MSH-10
            processing_id = get(parts, 10, "P") or "P"     # MSH-11
            break

    stamp = datetime.now().strftime("%Y%m%d%H%M%S")
    own_id = stamp
    msa = f"MSA|{code}|{received_id}"
    if error:
        msa += f"||||{error}"
    ack = (f"MSH|^~\\&|LIS||||{stamp}||ACK^R01|{own_id}|{processing_id}"
           f"|2.3.1||||||UNICODE\r{msa}\r")
    return SB + ack.encode("utf-8") + EB + CR


def build_orr(message: str) -> bytes:
    """ORR^O02 reply to a worklist query (spec 4.2.4 / 5.5).

    This returns 'acknowledged, no worklist found', which is a valid
    answer and stops the analyzer waiting. To return real worklist data,
    append PID / PV1 / ORC / OBR segments here — see README.
    """
    received_id = "1"
    for segment in split_segments(message):
        if segment.startswith("MSH"):
            received_id = get(segment.split("|"), 9, "1")
            break
    stamp = datetime.now().strftime("%Y%m%d%H%M%S")
    orr = (f"MSH|^~\\&|LIS||||{stamp}||ORR^O02|{stamp}|P|2.3.1"
           f"||||||UNICODE\rMSA|AA|{received_id}\r")
    return SB + orr.encode("utf-8") + EB + CR


# ======================================================================
# Odoo JSON-RPC client (standard library only)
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
    """Odoo unreachable -> write to disk rather than lose the result."""
    folder = CFG.get("spool_dir", "./spool")
    os.makedirs(folder, exist_ok=True)
    name = f"{payload['sample_id']}_{payload['run_date']}".replace(":", "")
    name = "".join(c for c in name if c.isalnum() or c in "-_.") + ".json"
    with open(os.path.join(folder, name), "w", encoding="utf-8") as fh:
        json.dump({"error": reason, "payload": payload}, fh, indent=2)
    LOG.error("Spooled to %s/%s (%s)", folder, name, reason)

def iter_frames(buffer: bytes):
    """Pull every complete MLLP frame out of `buffer`.

    Returns (frames, remainder). Bytes before the start block are thrown
    away: the BC-5150 emits a bare 0x02 every few seconds between messages,
    and leaving those in front of the 0x0B would push the MSH segment off
    the start of the message, so it would parse as an unknown type and be
    rejected. The end block is accepted with or without its trailing CR.
    """
    frames = []
    while True:
        end = buffer.find(EB)
        if end == -1:
            break
        frame, rest = buffer[:end], buffer[end + 1:]
        if rest[:1] == CR:
            rest = rest[1:]
        buffer = rest
        start = frame.rfind(SB)
        if start != -1:
            frame = frame[start + 1:]
        if frame.strip():
            frames.append(frame)
    return frames, buffer


def handle_frame(frame: bytes, send) -> None:
    """Process one MLLP frame and write any reply through `send`.

    Lifted out of the request handler so the same code serves both
    directions: the bridge listening for an analyzer that dials in, and
    the bridge dialling an analyzer that listens (the BC-5150).
    """
    message = frame.decode(CFG.get("encoding", "utf-8"), errors="replace")
    LOG.debug("RAW>>> %s", message.replace("\r", "\n"))

    mtype = message_type(message)

    if mtype.startswith("ORM"):
        LOG.info("Worklist query received — replying 'no worklist'")
        send(build_orr(message))
        return

    if not mtype.startswith("ORU"):
        LOG.warning("Unsupported message type %r — rejecting", mtype)
        send(build_ack(message, "AR", "200"))
        return

    try:
        payload = parse_oru(message)
    except Exception:
        LOG.exception("Parse failure")
        send(build_ack(message, "AE", "207"))
        return

    kind = "QC" if payload["is_qc"] else "Sample"
    LOG.info("%s %s — %d parameters, %d flags", kind,
             payload["sample_id"],
             sum(1 for l in payload["lines"] if l["kind"] == "parameter"),
             sum(1 for l in payload["lines"] if l["kind"] == "flag"))

    # Acknowledge FIRST — never leave the analyzer waiting on Odoo.
    send(build_ack(message, "AA"))

    if payload["is_qc"] and not CFG.get("store_qc", "true").lower() \
            in ("1", "true", "yes"):
        LOG.info("QC storage disabled — discarded")
        return

    try:
        result = send_to_odoo(payload)
        LOG.info("Odoo: %s (id=%s)", result.get("status"), result.get("id"))
    except Exception as exc:
        spool(payload, str(exc))



# ======================================================================
# TCP server
# ======================================================================
class MLLPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        LOG.info("Analyzer connected from %s", self.client_address[0])
        buffer = b""
        self.request.settimeout(float(CFG.get("socket_timeout", 300)))
        try:
            while True:
                chunk = self.request.recv(8192)
                if not chunk:
                    break
                buffer += chunk
                frames, buffer = iter_frames(buffer)
                for frame in frames:
                    handle_frame(frame, self.request.sendall)
        except Exception as exc:
            LOG.exception("Connection error: %s", exc)
        finally:
            LOG.info("Analyzer disconnected")

class ThreadedServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def run_client():
    """Dial the analyzer and stay on the line.

    The BC-5150 has no LIS address field on its Protocol Setup screen: it
    listens on TCP 5100 and expects the LIS to connect to it. Two servers
    waiting for each other is why nothing ever arrived, and why pressing
    Comm. reported a network error - the analyzer had nobody to send to.

    The link is held open and re-dialled on any drop, because the analyzer
    only transmits while a client is attached.
    """
    host = CFG.get("analyzer_host", "")
    port = int(CFG.get("analyzer_port", 5100))
    delay = float(CFG.get("reconnect_delay", 5))
    if not host:
        raise SystemExit("mode=client needs analyzer_host in the config")

    while True:
        try:
            LOG.info("Dialling analyzer at %s:%s ...", host, port)
            with socket.create_connection((host, port), timeout=15) as sock:
                LOG.info("Connected to analyzer %s:%s", host, port)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
                sock.settimeout(float(CFG.get("socket_timeout", 300)))
                buffer = b""
                while True:
                    chunk = sock.recv(8192)
                    if not chunk:
                        LOG.warning("Analyzer closed the connection")
                        break
                    buffer += chunk
                    frames, buffer = iter_frames(buffer)
                    for frame in frames:
                        handle_frame(frame, sock.sendall)
        except KeyboardInterrupt:
            raise
        except Exception as exc:
            LOG.error("Analyzer link lost: %s", exc)
        LOG.info("Redialling in %.0fs", delay)
        time.sleep(delay)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="config.ini")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    parser = configparser.ConfigParser()
    if not parser.read(args.config):
        raise SystemExit(f"Config file not found: {args.config}")
    CFG.update(parser["bridge"])

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(message)s")

    mode = CFG.get("mode", "server").strip().lower()

    try:
        odoo_login()
    except Exception as exc:
        LOG.warning("Could not reach Odoo at startup (%s). "
                    "Results will be spooled until it comes back.", exc)

    if mode == "client":
        try:
            run_client()
        except KeyboardInterrupt:
            LOG.info("Stopped")
        return

    host = CFG.get("listen_host", "0.0.0.0")
    port = int(CFG.get("listen_port", 5100))
    LOG.info("Listening for the analyzer on %s:%s", host, port)
    with ThreadedServer((host, port), MLLPHandler) as server:
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            LOG.info("Stopped")


if __name__ == "__main__":
    main()
