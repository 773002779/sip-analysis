#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""打印 siptrace 在某个时间点之后的通话与诊断（实验室验证用）。

兼容 CentOS 7 自带的 Python 2.7 与 Python 3：
    python lab_report.py http://127.0.0.1:8080 1700000000000
"""
from __future__ import print_function, unicode_literals

import json
import sys

# CentOS 7 的 Python 2.7 默认 stdout 是 ASCII；中文诊断文本直接 print 会抛
# UnicodeEncodeError。统一按 UTF-8 输出（Python 3 默认就是 UTF-8）。
if sys.version_info[0] < 3:
    import codecs
    sys.stdout = codecs.getwriter("utf-8")(sys.stdout)

try:
    from urllib.request import urlopen
except ImportError:  # Python 2
    from urllib2 import urlopen

API = sys.argv[1].rstrip("/")
SINCE_MS = int(sys.argv[2])


def get(path):
    return json.loads(urlopen(API + path, timeout=10).read().decode("utf-8"))


calls = get("/api/calls?limit=200")
calls = [c for c in calls if int(c.get("StartedAt") or 0) >= SINCE_MS]
calls.sort(key=lambda c: (c.get("StartedAt") or 0, c.get("CallID") or ""))

if not calls:
    print("（该时间点之后没有入库通话）")
    sys.exit(0)

print("通话数：%d" % len(calls))
for c in calls:
    cid = c["CallID"]
    print("")
    print("CALL %s" % cid)
    print("  state=%s group=%s from=%s to=%s started=%s ended=%s problem=%s" % (
        c.get("State"), c.get("GroupID") or "-", c.get("From"), c.get("To"),
        c.get("StartedAt"), c.get("EndedAt") or 0, c.get("HasProblem")))
    d = get("/api/calls/" + cid)
    print("  hops=%s legs=%d streams=%d msgs=%d" % (
        ",".join(d.get("hops") or []) or "-", len(d.get("legs") or []),
        len(d.get("streams") or []), len(d.get("msgs") or [])))
    fs = d.get("findings") or []
    if not fs:
        print("  findings: 无")
        continue
    for f in fs:
        print("  [%s] %s (%s) %s" % (
            f.get("Severity"), f.get("RuleID"), f.get("Category"), f.get("Text")))
        ev = f.get("EvidenceJSON") or ""
        if ev:
            print("        evidence=%s" % ev)
