#!/usr/bin/env python3
"""Run upstream's bitcoin-tx golden-output suite (test/util/data/bitcoin-util-test.json),
mirroring test/util/bitcoin-util-test.py's checks: exact stdout vs the expected file, return
code, and expected error text on stderr. Prints PASS/FAIL per test and a final 'COUNTS p f'."""
import json, os, subprocess, sys

data_dir, tx_bin = sys.argv[1], sys.argv[2]
tests = json.load(open(os.path.join(data_dir, "bitcoin-util-test.json")))
passed = failed = 0
for i, t in enumerate(tests):
    ok, why = True, ""
    stdin = open(os.path.join(data_dir, t["input"])).read() if "input" in t else None
    try:
        p = subprocess.run([tx_bin] + t["args"], input=stdin, capture_output=True, text=True, timeout=60)
    except Exception as e:  # noqa: BLE001
        ok, why = False, "exec: %s" % e
        p = None
    if p is not None:
        if "output_cmp" in t:
            want = open(os.path.join(data_dir, t["output_cmp"])).read()
            if p.stdout != want:
                ok, why = False, "stdout mismatch vs %s" % t["output_cmp"]
        if p.returncode != t.get("return_code", 0):
            ok, why = False, "rc %d != %d" % (p.returncode, t.get("return_code", 0))
        if "error_txt" in t and t["error_txt"] not in p.stderr:
            ok, why = False, "missing error text %r" % t["error_txt"]
    if ok:
        passed += 1
    else:
        failed += 1
    print("%s [%d] %s %s" % ("PASS" if ok else "FAIL", i, t.get("description", ""), why))
print("COUNTS %d %d" % (passed, failed))
