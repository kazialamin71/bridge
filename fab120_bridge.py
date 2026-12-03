#!/usr/bin/env python3
"""
HL7 / MLLP bridge:  Agappe Mispa FAB120  ->  Odoo 19

Implements Agappe's "LIS Interface Manual" (HL7 v2.5, chemistry analyzer):

  * MLLP framing            <SB=0x0B> data <EB=0x1C><CR=0x0D>   (spec s.1.3)
  * ORU^R01 in  / ACK^R01 out                                   (spec s.3.2)
  * QRY^Q02 in  / DSR^Q03 out  (sample application query)       (spec s.3.3)
  * MSH-16 = 0 patient sample / 1 calibration / 2 QC             (spec s.1.7.1)
  * HL7 version 2.5 (NOT 2.3.1 like the Mindray BC-5150 line)

This is a sibling of mllp_bridge.py, not a shared codepath: the two
manufacturers' HL7 dialects diverge in almost every field (OBX-3 carries no
component here, item names live in OBX-4; calibration/QC data rides on OBR
alone with no OBX at all; the ack version and MSH-16 semantics differ). Kept
separate so a change for one analyzer can never regress the other.

Run:      python3 fab120_bridge.py --config config.fab120.ini
Test:     python3 simulate_fab120.py
"""

import argparse
import configparser
import json
import logging
import os
import socket
import socketserver
import time
from datetime import datetime, timedelta, timezone
import urllib.request

LOG = logging.getLogger("fab120")

# --- MLLP framing bytes (spec section 1.3) -----------------------------
SB = b"\x0b"   # Start Block  <VT>
EB = b"\x1c"   # End Block    <FS>
CR = b"\x0d"   # Carriage Return

CFG = {}

# ======================================================================
# Calibration rule codes — OBR-9 when MSH-16=1 (spec section 3, table
# under "Collection Volume ... Used as calibration rule")
# ======================================================================
CAL_RULES = {
    "0": "One-point linear", "1": "Two-point linear",
    "2": "Multiple-point linear", "3": "Logistic-Log4P",
    "4": "Logistic-Log5P", "5": "Exponential5P",
    "6": "Polynomial5P", "7": "Parabola", "8": "Spline",
}

# Calibration parameter names by rule (spec section 3, "Different Cal
# rules have different Cal parameters"). Spline has 4*(n-1) params and is
# left unlabelled (p1, p2, ...) since its count depends on liquid count.
CAL_PARAM_NAMES = {
    "0": ["K", "R0"], "1": ["K", "R0"], "2": ["K", "R0"],
    "3": ["K", "R0", "a", "b"],
    "4": ["K", "R0", "a", "b", "c"],
    "5": ["K", "R0", "a", "b", "c"],
    "6": ["R0", "a", "b", "c", "d"],
    "7": ["R0", "a", "b"],
}

# MSA-6 condition codes (spec section 1.7.2) — used to build ACKs and to
# translate errors we return into the words the manual defines.
MSA_CONDITIONS = {
    "0": "Message accepted",
    "100": "Segment sequence error",
    "101": "Required field missing",
    "102": "Data type error",
    "103": "Table value not found",
    "200": "Unsupported message type",
    "201": "Unsupported event code",
    "202": "Unsupported processing id",
    "203": "Unsupported version id",
    "204": "Unknown key identifier",
    "205": "Duplicate key identifier",
    "206": "Application record locked",
    "207": "Application internal error",
}


# ======================================================================
# HL7 parsing helpers
# ======================================================================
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
    """Fields subdivide on '^'. e.g. FamilyName^GivenName"""
    try:
        return value.split("^")[index].strip()
    except (IndexError, AttributeError):
        return default


def components(value):
    """Split a repeating field ('V1^V2^...^Vi') into a clean list."""
    if not value:
        return []
    return [v.strip() for v in value.split("^")]


def parse_ts(value):
    """TS format: 14 digits yyyymmddhhMMss or 8 digits yyyymmdd (spec s.3.1).

    Odoo stores UTC; the analyzer's clock is normally local time.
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
    """Return MSH-9, e.g. 'ORU^R01' or 'QRY^Q02'."""
    for segment in split_segments(message):
        if segment.startswith("MSH"):
            return get(segment.split("|"), 8)          # MSH-9 -> index 8
    return ""


def msh_control_id(message: str) -> str:
    for segment in split_segments(message):
        if segment.startswith("MSH"):
            return get(segment.split("|"), 9, "1")      # MSH-10 -> index 9
    return "1"


def _split_si(value: str):
    """A numeric OBX-5 with '^' inside is the SI (Serum Index) triple:
    result1=turbidity(L), result2=hemolysis(H), result3=jaundice(I)
    (spec section 1.7.5 closing note). Any other multi-valued OBX-5
    would be unexpected for this analyzer, so the same split is applied
    generically rather than gating on a specific item name/code.
    """
    parts = components(value)
    labels = ["Lipemia (L)", "Hemolysis (H)", "Icterus (I)"]
    return list(zip(labels, parts))


# ======================================================================
# ORU^R01 parsing — dispatches on MSH-16 (spec section 1.7.1 / 3)
# ======================================================================
def parse_oru(message: str) -> dict:
    segments = split_segments(message)
    msh = next((s for s in segments if s.startswith("MSH")), "")
    msh_parts = msh.split("|")
    record_code = get(msh_parts, 15)                    # MSH-16 -> index 15
    record_type = {"0": "sample", "1": "calibration", "2": "qc"}.get(
        record_code, "sample")

    if record_type == "sample":
        payload = _parse_sample(segments)
    elif record_type == "calibration":
        payload = _parse_calibration(segments)
    else:
        payload = _parse_qc(segments)

    payload["record_type"] = record_type
    payload["is_qc"] = record_type == "qc"
    payload["raw_message"] = message
    if not payload.get("run_date"):
        payload["run_date"] = now_utc()
    if not payload.get("instrument"):
        payload["instrument"] = CFG.get("instrument_name", "Agappe FAB120")
    return payload


def _parse_sample(segments) -> dict:
    """MSH-16=0: MSH, PID, OBR, {OBX} (spec section 1.6, 1.7.3-1.7.5)."""
    payload = {
        "sample_id": "", "patient_ref": "", "patient_name": "", "sex": "",
        "run_date": "", "instrument": "", "operator": "",
        "department": "", "bed": "", "remark": "", "lines": [],
    }
    extra = []   # human-readable extras with no dedicated field yet

    for segment in segments:
        parts = segment.split("|")
        seg = parts[0].strip()

        if seg == "MSH":
            payload["instrument"] = get(parts, 3)        # MSH-4, facility model

        elif seg == "PID":
            payload["patient_ref"] = get(parts, 3)                    # PID-3
            payload["bed"] = get(parts, 4)                            # PID-4
            raw_name = get(parts, 5)                                  # PID-5
            family = component(raw_name, 0)
            given = component(raw_name, 1)
            payload["patient_name"] = " ".join(x for x in (given, family) if x)
            dob = parse_ts(get(parts, 7))                             # PID-7
            payload["sex"] = get(parts, 8)                            # PID-8
            blood_type = get(parts, 9)                                # PID-9
            address = get(parts, 11)                                  # PID-11
            phone = get(parts, 13)                                    # PID-13
            if dob:
                extra.append(f"DOB: {dob}")
            if blood_type:
                extra.append(f"Blood type: {blood_type}")
            if address:
                extra.append(f"Address: {address}")
            if phone:
                extra.append(f"Phone: {phone}")

        elif seg == "OBR":
            barcode = get(parts, 2)                                   # OBR-2
            sample_no = get(parts, 3)                                 # OBR-3
            payload["sample_id"] = barcode or sample_no
            obs_time = parse_ts(get(parts, 7))                        # OBR-7
            if obs_time:
                payload["run_date"] = obs_time
            stat = get(parts, 5)                                      # OBR-5
            clinical_info = get(parts, 13)                            # OBR-13
            specimen_source = get(parts, 15)                          # OBR-15
            provider = get(parts, 16)                                 # OBR-16
            characteristics = get(parts, 18)                          # OBR-18
            payload["department"] = component(provider, 21) or ""
            payload["operator"] = component(provider, 0) or provider
            if stat == "Y":
                extra.append("Priority: STAT")
            if specimen_source:
                extra.append(f"Specimen: {specimen_source}")
            if clinical_info:
                extra.append(f"Clinical info: {clinical_info}")
            if characteristics:
                extra.append(f"Sample characteristics: {characteristics}")

        elif seg == "OBX":
            value_type = get(parts, 2)                                # OBX-2
            code = get(parts, 3)                                      # OBX-3 (no components here)
            name = get(parts, 4) or code                              # OBX-4 is the item name
            raw_value = get(parts, 5)                                 # OBX-5

            if not code and not name:
                continue   # filler row with nothing in it

            if value_type == "NM" and "^" in raw_value:
                # SI (serum index) triple result — spec 1.7.5 closing note.
                for label, value in _split_si(raw_value):
                    payload["lines"].append({
                        "code": code, "name": f"{name} - {label}",
                        "value": value, "unit": get(parts, 6),
                        "ref_range": get(parts, 7),
                        "abnormal_flag": get(parts, 8),
                        "value_type": value_type, "status": get(parts, 11),
                        "kind": "parameter",
                    })
                continue

            if not raw_value:
                continue

            payload["lines"].append({
                "code": code, "name": name, "value": raw_value,
                "unit": get(parts, 6),                                # OBX-6
                "ref_range": get(parts, 7),                           # OBX-7
                "abnormal_flag": get(parts, 8),                       # OBX-8
                "value_type": value_type,
                "status": get(parts, 11),                            # OBX-11
                "kind": "parameter",
            })

    if extra:
        payload["remark"] = "\n".join(extra)
    if not payload["sample_id"]:
        payload["sample_id"] = "NOSAMPLE-" + (payload["run_date"] or now_utc()).replace(" ", "_")
    return payload


def _parse_calibration(segments) -> dict:
    """MSH-16=1: MSH, OBR only — no OBX (spec section 1.6/3).

    One message = one item's calibration event. Liquid-level fields
    (OBR 12-17) and parameter values (OBR-20) each repeat once per
    calibration liquid, joined with '^' in the same order.
    """
    payload = {
        "sample_id": "", "run_date": "", "instrument": "",
        "remark": "", "lines": [],
    }
    for segment in segments:
        parts = segment.split("|")
        seg = parts[0].strip()

        if seg == "MSH":
            payload["instrument"] = get(parts, 3)

        elif seg == "OBR":
            item_no = get(parts, 2)                                   # OBR-2
            item_name = get(parts, 3) or item_no                      # OBR-3
            payload["sample_id"] = f"CAL-{item_name or item_no}"
            cal_time = parse_ts(get(parts, 7))                        # OBR-7
            if cal_time:
                payload["run_date"] = cal_time
            rule_code = get(parts, 9)                                 # OBR-9
            rule_name = CAL_RULES.get(rule_code, rule_code or "Unknown")

            liquid_no = components(get(parts, 12))                    # OBR-12
            liquid_name = components(get(parts, 13))                  # OBR-13
            liquid_lot = components(get(parts, 14))                   # OBR-14
            liquid_valid = components(get(parts, 15))                 # OBR-15
            liquid_std = components(get(parts, 16))                   # OBR-16
            liquid_level = components(get(parts, 17))                 # OBR-17
            response = get(parts, 18)                                 # OBR-18
            param_values = components(get(parts, 20))                 # OBR-20
            param_names = CAL_PARAM_NAMES.get(
                rule_code, [f"p{i+1}" for i in range(len(param_values))])

            payload["lines"].append({
                "code": item_no, "name": "Calibration rule",
                "value": rule_name, "kind": "parameter",
            })
            payload["lines"].append({
                "code": item_no, "name": "Response",
                "value": response, "kind": "parameter",
            })

            n_liquids = max(len(liquid_no), len(liquid_name), 1)
            for i in range(n_liquids):
                bits = []
                if i < len(liquid_name) and liquid_name[i]:
                    bits.append(liquid_name[i])
                if i < len(liquid_lot) and liquid_lot[i]:
                    bits.append(f"lot {liquid_lot[i]}")
                if i < len(liquid_level) and liquid_level[i]:
                    bits.append(f"level {liquid_level[i]}")
                if i < len(liquid_valid) and liquid_valid[i]:
                    bits.append(f"valid {liquid_valid[i]}")
                payload["lines"].append({
                    "code": item_no, "name": f"Cal liquid {i + 1}",
                    "value": " / ".join(bits) or (
                        liquid_no[i] if i < len(liquid_no) else ""),
                    "unit": liquid_std[i] if i < len(liquid_std) else "",
                    "kind": "parameter",
                })

            for i, value in enumerate(param_values):
                label = param_names[i] if i < len(param_names) else f"p{i + 1}"
                payload["lines"].append({
                    "code": item_no, "name": f"Cal param {label}",
                    "value": value, "kind": "parameter",
                })

            payload["remark"] = f"Item: {item_name}  Rule: {rule_name}"

    if not payload["run_date"]:
        payload["run_date"] = now_utc()
    if not payload["sample_id"]:
        payload["sample_id"] = "CAL-" + now_utc().replace(" ", "_")
    return payload


def _parse_qc(segments) -> dict:
    """MSH-16=2: MSH, OBR only — no OBX (spec section 1.6/3)."""
    payload = {
        "sample_id": "", "run_date": "", "instrument": "",
        "remark": "", "qc_level": "", "lines": [],
    }
    for segment in segments:
        parts = segment.split("|")
        seg = parts[0].strip()

        if seg == "MSH":
            payload["instrument"] = get(parts, 3)

        elif seg == "OBR":
            item_no = get(parts, 2)                                   # OBR-2
            item_name = get(parts, 3) or item_no                      # OBR-3
            payload["sample_id"] = f"QC-{item_name or item_no}"
            qc_time = parse_ts(get(parts, 7))                         # OBR-7
            if qc_time:
                payload["run_date"] = qc_time

            qc_no = components(get(parts, 12))                        # OBR-12
            qc_name = components(get(parts, 13))                      # OBR-13
            qc_lot = components(get(parts, 14))                       # OBR-14
            qc_valid = components(get(parts, 15))                     # OBR-15
            qc_level = components(get(parts, 17))                     # OBR-17
            qc_mean = components(get(parts, 18))                      # OBR-18
            qc_sd = components(get(parts, 19))                        # OBR-19
            qc_result = components(get(parts, 20))                    # OBR-20

            payload["qc_level"] = "/".join(qc_level) or ""

            n = max(len(qc_no), len(qc_result), 1)
            for i in range(n):
                mean = qc_mean[i] if i < len(qc_mean) else ""
                sd = qc_sd[i] if i < len(qc_sd) else ""
                result = qc_result[i] if i < len(qc_result) else ""
                name_bits = [item_name]
                if i < len(qc_name) and qc_name[i]:
                    name_bits.append(qc_name[i])
                ref_range = f"{mean} +/- {sd}" if mean or sd else ""
                payload["lines"].append({
                    "code": item_no, "name": " ".join(name_bits),
                    "value": result, "ref_range": ref_range,
                    "kind": "parameter",
                })

            bits = []
            if qc_lot and qc_lot[0]:
                bits.append(f"lot {qc_lot[0]}")
            if qc_valid and qc_valid[0]:
                bits.append(f"valid {qc_valid[0]}")
            payload["remark"] = f"Item: {item_name}" + (
                "  " + " / ".join(bits) if bits else "")

    if not payload["run_date"]:
        payload["run_date"] = now_utc()
    if not payload["sample_id"]:
        payload["sample_id"] = "QC-" + now_utc().replace(" ", "_")
    return payload


# ======================================================================
# Outbound messages
# ======================================================================
def build_ack(message: str, code: str = "AA", condition: str = "0") -> bytes:
    """ACK^R01 per spec section 1.7.2 / 3.2.

    MSA-2 must echo MSH-10 of the message being acknowledged. Version is
    HL7 2.5 here (the FAB120 manual's own examples use 2.5, unlike the
    Mindray BC-5150's 2.3.1) — sending the wrong version risks the
    analyzer rejecting the ACK and re-queuing the sample forever.
    """
    received_id = msh_control_id(message)
    stamp = datetime.now().strftime("%Y%m%d%H%M%S")
    text = MSA_CONDITIONS.get(condition, "Message accepted")
    msa = f"MSA|{code}|{received_id}|{text}|||{condition}|"
    ack = (f"MSH|^~\\&|||||{stamp}||ACK^R01|{stamp}|P|2.5||||0||UNICODE|||"
           f"\r{msa}\r")
    return SB + ack.encode("utf-8") + EB + CR


def build_dsr_no_data(message: str) -> bytes:
    """DSR^Q03 reply to a QRY^Q02 sample-application query (spec 1.7.6-11,
    3.3), answering 'query understood, nothing on file' (QAK=NF).

    This keeps the analyzer from hanging on a query, without requiring a
    live worklist in Odoo. To serve real patient/test-order data, extend
    this to look up the barcode (QRD-8, see parse below) in Odoo — e.g.
    against leih_patient / leih_diagnostic_catalog — and emit one DSP
    segment per field of spec section 1.7.10's table (barcode and item
    numbers are mandatory, everything else may be blank), ending with a
    blank-valued DSC segment to mark end-of-data.
    """
    received_id = msh_control_id(message)
    stamp = datetime.now().strftime("%Y%m%d%H%M%S")
    dsr = (f"MSH|^~\\&|||||{stamp}||DSR^Q03|{stamp}|P|2.5||||||UNICODE|||"
           f"\rMSA|AA|{received_id}|Message accepted|||0|"
           f"\rERR|0|"
           f"\rQAK|SR|NF|"
           f"\rDSC||\r")
    return SB + dsr.encode("utf-8") + EB + CR


# ======================================================================
# Odoo JSON-RPC client (standard library only) — identical contract to
# mllp_bridge.py's, so both bridges can point at the same lab.result model.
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
    """Pull every complete MLLP frame out of `buffer`. See mllp_bridge.py's
    version of this function for the reasoning — identical here."""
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
    message = frame.decode(CFG.get("encoding", "utf-8"), errors="replace")
    LOG.debug("RAW>>> %s", message.replace("\r", "\n"))

    mtype = message_type(message)

    if mtype.startswith("QRY"):
        LOG.info("Sample-application query received — replying 'no data found'")
        send(build_dsr_no_data(message))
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

    LOG.info("%s %s — %d line(s)", payload["record_type"].upper(),
              payload["sample_id"], len(payload.get("lines", [])))

    # Acknowledge FIRST — never leave the analyzer waiting on Odoo.
    send(build_ack(message, "AA"))

    if payload["is_qc"] and not CFG.get("store_qc", "true").lower() \
            in ("1", "true", "yes"):
        LOG.info("QC storage disabled — discarded")
        return
    if payload["record_type"] == "calibration" and not CFG.get(
            "store_calibration", "true").lower() in ("1", "true", "yes"):
        LOG.info("Calibration storage disabled — discarded")
        return

    try:
        result = send_to_odoo(payload)
        LOG.info("Odoo: %s (id=%s)", result.get("status"), result.get("id"))
    except Exception as exc:
        spool(payload, str(exc))


# ======================================================================
# TCP server / client (identical shape to mllp_bridge.py)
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
    """Dial the analyzer and stay on the line (used if the FAB120's LIS
    setup screen has no 'server IP' field of its own, mirroring the
    BC-5150's behaviour — check your unit's Communication setup menu)."""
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
    ap.add_argument("--config", default="config.fab120.ini")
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
    port = int(CFG.get("listen_port", 5200))
    LOG.info("Listening for the analyzer on %s:%s", host, port)
    with ThreadedServer((host, port), MLLPHandler) as server:
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            LOG.info("Stopped")


if __name__ == "__main__":
    main()
