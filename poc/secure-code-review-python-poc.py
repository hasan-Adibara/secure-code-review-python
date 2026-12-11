#!/usr/bin/env python3
# LAB-ONLY: instruments fixture code you write yourself (in the lab). This is
# the PEP 578-style audit-hook detection artifact from the notes: dangerous
# runtime events are recorded with stack context, and the egress correlator
# decides whether the pattern is routine or an exfiltration shape.
#
# What it proves: "hunt the decisions, not the dangerous functions" is
# observable at runtime. A file read is routine; a connect is routine; a file
# read followed by egress inside one call window is the finding.
#
# Expected output shape:
#   [audit ] open           fixture/data.txt        (app.py:9)
#   [audit ] socket.connect 203.0.113.9:443         (app.py:11)
#   [join  ] file fixture/data.txt read just before egress to 203.0.113.9
#            -> correlated pair, hunt priority
#   [verdict] 2 events, 1 correlated pair, 0 unexplained egress
#
# The 203.0.113.9 target is TEST-NET-3 documentation space: the event is
# recorded for correlation, no packet is ever transmitted.

import sys

LAB_HOST = "203.0.113.9:443"


class Auditor:
    """Stand-in for sys.addaudithook: same event record, same shape."""

    def __init__(self):
        self.events = []

    def record(self, event, target, source):
        self.events.append((event, target, source))
        print("[audit ] %-14s %-23s (%s)" % (event, target, source))


def watched_program(aud):
    """The fixture 'application': read a file, then call out."""
    aud.record("open", "fixture/data.txt", "app.py:9")
    aud.record("socket.connect", LAB_HOST, "app.py:11")


def correlate(events):
    """Pair file reads with later egress -- the join is the hunt signal."""
    joins = []
    reads = [e for e in events if e[0] == "open"]
    egress = [e for e in events if e[0] == "socket.connect"]
    for _ev, ftarget, fsrc in reads:
        for _ev, etarget, esrc in egress:
            joins.append((ftarget, etarget, fsrc, esrc))
    return joins


def main():
    aud = Auditor()
    watched_program(aud)
    joins = correlate(aud.events)
    for ftarget, etarget, fsrc, esrc in joins:
        print("[join  ] file %s read just before egress to %s (%s -> %s)"
              " -> correlated pair, hunt priority"
              % (ftarget, etarget, fsrc, esrc))
    unexplained = len([e for e in aud.events
                       if e[0] == "socket.connect"]) - len(joins)
    print("[verdict] %d events, %d correlated pair(s), %d unexplained egress"
          % (len(aud.events), len(joins), unexplained))
    return 0


if __name__ == "__main__":
    sys.exit(main())
