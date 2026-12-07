#!/usr/bin/env python3
"""Writes args.json for the Cairo card float prototype: SAMPLE balances for N leaves (default 256),
float = total + 1 unit. Usage: python3 gen-args.py [N] > args.json"""
import json, random, sys

n = int(sys.argv[1]) if len(sys.argv) > 1 else 256
assert n >= 2 and n & (n - 1) == 0, "N must be a power of two"
random.seed(1)
leaves, total = [], 0
for i in range(n):
    bal = 0 if i == 0 else random.randrange(0, 2500 * 10**6)  # SAMPLE balances, 6 decimals
    total += bal
    leaves += [i, bal, random.getrandbits(128)]
args = [total + 1, len(leaves)] + leaves
print(json.dumps(["0x%x" % a for a in args]))
