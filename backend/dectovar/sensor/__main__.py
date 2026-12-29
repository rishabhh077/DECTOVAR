"""DECTOVAR sensor: turn packets or Zeek logs into flows and send them to the ingest API.

    python -m dectovar.sensor pcap  capture.pcap   [--rebase] [--api http://127.0.0.1:8000]
    python -m dectovar.sensor zeek  conn.log       [--rebase]
    sudo --preserve-env=DECTOVAR_SENSOR_KEY python -m dectovar.sensor live --interface en0 [--filter "ip"]
                                                          (needs root; UNTESTED)

The sensor key is read from DECTOVAR_SENSOR_KEY (create one under Settings → Sensors, or POST /sensors), not from
the command line, where other users could see it. --dry-run prints the flows as JSON lines instead of sending.
pcap and Zeek imports are recordings: stored as their own replay run (origin "replay"), never as live data, and
deletable like any run. Only `live` sends live data. Events keep their capture times; --rebase shifts them so the
capture ends now, to land in the dashboard's windows (the origin stays replay).
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from collections.abc import Iterable
from typing import Any

from dectovar.sensor.send import Sender, SendError, capture_span, http_poster, rebase

PARTIAL = 2  # exit status of an import whose file was cut short (D28): the complete records were imported


def _cut_short(cmd: str, path: str) -> bool:
    if cmd == "pcap":
        from dectovar.sensor.flows import pcap_cut_short

        return pcap_cut_short(path)
    from dectovar.sensor.zeek import conn_log_cut_short

    return conn_log_cut_short(path)


def _partial_warning(path: str, stats: Any, cmd: str) -> int:
    """The one warning line and exit status for a file cut short, else 0."""
    if not stats.cut_short:
        return 0
    print(
        f"warning: {path} is cut short after {stats.records} {_what(cmd)}; imported as a partial recording",
        file=sys.stderr,
    )
    return PARTIAL


def _source(args: argparse.Namespace, stats: Any) -> Iterable[dict[str, Any]]:
    if args.cmd == "pcap":
        from dectovar.sensor.flows import pcap_flows

        return pcap_flows(args.file, stats)
    from dectovar.sensor.zeek import conn_log_flows

    return conn_log_flows(args.file, stats)


def _what(cmd: str) -> str:
    return "packets" if cmd == "pcap" else "log records"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="python -m dectovar.sensor", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    p.add_argument("--api", default=os.environ.get("DECTOVAR_API", "http://127.0.0.1:8000"))
    p.add_argument("--dry-run", action="store_true", help="print flows as JSON lines; send nothing")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)
    for name, what in (("pcap", "a pcap or pcapng file"), ("zeek", "a Zeek conn.log (TSV or JSON)")):
        s = sub.add_parser(name, help=f"import {what}")
        s.add_argument("file")
        s.add_argument("--rebase", action="store_true", help="shift times so the capture ends now")
    lv = sub.add_parser("live", help="capture on an interface (needs root; untested)")
    lv.add_argument("--interface", "-i", required=True)
    lv.add_argument("--filter", default="ip or ip6", help="BPF filter (default: %(default)s)")
    a = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO if a.verbose else logging.WARNING, format="%(levelname)s %(message)s")

    if a.cmd in ("pcap", "zeek") and not os.path.isfile(a.file):
        print(f"error: {a.file} not found", file=sys.stderr)
        return 2
    from dectovar.sensor.flows import ReadError, ReadStats

    stats = ReadStats()
    if a.dry_run:
        if a.cmd == "live":
            print("error: --dry-run is for pcap and zeek imports", file=sys.stderr)
            return 2
        try:
            for f in _source(a, stats):
                print(json.dumps(f))
        except ReadError as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
        problem = stats.problem(a.file, _what(a.cmd))
        if problem:
            print(f"error: {problem}", file=sys.stderr)
            return 1
        print(f"{stats.flows} flows from {stats.records} {_what(a.cmd)}", file=sys.stderr)
        return _partial_warning(a.file, stats, a.cmd)
    key = os.environ.get("DECTOVAR_SENSOR_KEY", "").strip()
    if not key:
        print(
            "error: set DECTOVAR_SENSOR_KEY to a sensor key (Settings → Sensors, or POST /api/v1/sensors)",
            file=sys.stderr,
        )
        return 2
    # pcap and Zeek files are recordings (origin replay, their own run); only live capture is live
    from dectovar.sensor.send import new_recording

    rec = None if a.cmd == "live" else new_recording(a.file)
    if rec is not None:
        try:
            partial = _cut_short(a.cmd, a.file)
        except ReadError as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
        if partial:  # the name shows in the app and in reports
            rec["name"] = rec["name"][: 120 - len(" (partial)")] + " (partial)"
    sender = Sender(http_poster(a.api, key), recording=rec)
    try:
        if a.cmd == "live":
            from dectovar.sensor.live import NeedsRoot, run

            try:
                run(a.interface, a.filter or None, sender)
            except NeedsRoot as e:
                print(f"error: {e}", file=sys.stderr)
                return 3
        else:
            flows: Iterable[dict[str, Any]] = _source(a, stats)
            if a.rebase:
                lst = list(flows)
                if lst:
                    first, end = capture_span(lst)
                    flows = rebase(lst, first, end_ts=end)
                else:
                    flows = lst
            sender.add(flows)
            sender.flush()
            problem = stats.problem(a.file, _what(a.cmd))
            if problem:  # nothing was read, so nothing was sent (no recording run was created either)
                print(f"error: {problem}", file=sys.stderr)
                return 1
    except ReadError as e:
        print(f"error: {e}" + (f" ({sender.sent} flows were sent before this)" if sender.sent else ""), file=sys.stderr)
        return 1
    except SendError as e:
        print(f"error: {e} ({sender.sent} flows were sent before this)", file=sys.stderr)
        return 1
    print(
        f"sent {sender.sent} flows in {sender.batches} batches: {sender.accepted} accepted, {sender.rejected} rejected"
    )
    if rec is not None:
        print(f"stored as recording {rec['name']!r} (replay run {rec['id']}); it never appears as live data")
    if sender.rejected and not a.rebase:
        print("some rows were rejected; times more than 5 minutes in the future are refused", file=sys.stderr)
    return _partial_warning(a.file, stats, a.cmd) if rec is not None else 0


if __name__ == "__main__":
    raise SystemExit(main())
