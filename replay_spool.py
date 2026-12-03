#!/usr/bin/env python3
"""
Push spooled results into Odoo after an outage, then delete the files.

    python3 replay_spool.py --config config.ini
"""
import argparse
import configparser
import json
import logging
import os

import mllp_bridge as bridge

LOG = logging.getLogger("replay")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="config.ini")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    parser = configparser.ConfigParser()
    if not parser.read(args.config):
        raise SystemExit(f"Config file not found: {args.config}")
    bridge.CFG.update(parser["bridge"])

    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)-7s %(message)s")

    folder = bridge.CFG.get("spool_dir", "./spool")
    if not os.path.isdir(folder):
        LOG.info("Nothing spooled — %s does not exist", folder)
        return

    files = sorted(f for f in os.listdir(folder) if f.endswith(".json"))
    if not files:
        LOG.info("Spool is empty")
        return

    bridge.odoo_login()
    ok = failed = 0

    for name in files:
        path = os.path.join(folder, name)
        with open(path, encoding="utf-8") as fh:
            payload = json.load(fh)["payload"]

        if args.dry_run:
            LOG.info("[dry-run] would send %s", payload["sample_id"])
            continue

        try:
            result = bridge.send_to_odoo(payload)
            LOG.info("%s -> %s (id=%s)", payload["sample_id"],
                     result.get("status"), result.get("id"))
            os.remove(path)
            ok += 1
        except Exception as exc:
            LOG.error("%s failed: %s", payload["sample_id"], exc)
            failed += 1

    LOG.info("Done. %d sent, %d still spooled.", ok, failed)


if __name__ == "__main__":
    main()
