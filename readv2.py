#!/usr/bin/env python3
"""
Read Reentrancy Detector (Self-Contained)
==========================================
Works with just YOUR contracts. No cross-contract analysis needed.

Pattern:
  Condition 1 — CEI violated:
    external_call  →  state_variable written after  =  STALE variable

  Condition 2 — variable is readable by attacker:
    variable is public (auto getter exists)
    OR any external/public function reads and returns it

Both true → READ REENTRANCY

Usage:
    python3 read_reentrancy.py ./Vault.sol
    python3 read_reentrancy.py ./contracts/
    python3 read_reentrancy.py ./contracts/ --json
"""

import sys
import os
import json
import argparse

from slither.slither import Slither
from slither.core.variables.state_variable import StateVariable
from slither.slithir.operations import HighLevelCall, LowLevelCall, Transfer, Send


# ──────────────────────────────────────────────────────────────
#  Helpers
# ──────────────────────────────────────────────────────────────

GUARDS = {"nonReentrant", "noReentrant", "nonreentrant", "mutex", "lock", "locked"}

def has_guard(fn) -> bool:
    return any(m.name in GUARDS for m in fn.modifiers)


def is_external_call(node) -> bool:
    for ir in node.irs:
        if isinstance(ir, (HighLevelCall, LowLevelCall, Transfer, Send)):
            return True
    return False


def ordered_nodes(fn) -> list:
    try:
        return fn.nodes_ordered_dominators
    except Exception:
        return fn.nodes


# ──────────────────────────────────────────────────────────────
#  Condition 1 — Find stale variables (CEI violated)
# ──────────────────────────────────────────────────────────────

def find_stale_vars(slither) -> list:
    """
    Find all state variables written AFTER an external call.
    These are stale during the callback window.
    """
    stale = []

    for contract in slither.contracts:
        for fn in contract.functions:

            if has_guard(fn):
                continue
            if fn.visibility in ("internal", "private"):
                continue

            call_node = None

            for node in ordered_nodes(fn):

                if is_external_call(node):
                    call_node = node          # phase flip

                if call_node and node != call_node:
                    for var in node.state_variables_written:
                        stale.append({
                            "variable":   var,
                            "contract":   contract,
                            "function":   fn,
                            "call_node":  call_node,
                            "write_node": node,
                        })

    return stale


# ──────────────────────────────────────────────────────────────
#  Condition 2 — Is the stale variable readable?
# ──────────────────────────────────────────────────────────────

def find_readable(slither, stale_vars: list) -> list:
    """
    For each stale variable check two things:

    A) Is it public?
       → attacker can call vault.balances(user) directly from their callback

    B) Is there any external/public function that reads and returns it?
       → attacker can call that function from their callback

    Either one = variable is readable = READ REENTRANCY
    """
    findings = []
    seen = set()

    for sv in stale_vars:
        var      = sv["variable"]
        contract = sv["contract"]

        # ── Check A: variable is public ──────────────────────
        if var.visibility == "public":
            key = (sv["function"].canonical_name, var.name, "public_getter")
            if key not in seen:
                seen.add(key)
                findings.append({
                    "stale":        sv,
                    "readable_via": "public getter",
                    "reader_fn":    None,
                })

        # ── Check B: any external/public fn reads it ─────────
        for fn in contract.functions:

            if fn.visibility not in ("public", "external"):
                continue
            if fn == sv["function"]:
                continue

            for node in fn.nodes:
                node_writes = set(node.state_variables_written)

                # direct read
                reads = set(node.state_variables_read)

                for read_var in reads:
                    if read_var != var:
                        continue
                    # skip if node just writes the same var (e.g. += )
                    if var in node_writes:
                        continue

                    key = (sv["function"].canonical_name, fn.canonical_name, var.name)
                    if key not in seen:
                        seen.add(key)
                        findings.append({
                            "stale":        sv,
                            "readable_via": f"{fn.name}() reads it",
                            "reader_fn":    fn,
                            "read_node":    node,
                        })

    return findings


# ──────────────────────────────────────────────────────────────
#  Output
# ──────────────────────────────────────────────────────────────

BOLD  = "\033[1m"
GREEN = "\033[92m"
RED   = "\033[91m"
RESET = "\033[0m"

def node_str(node) -> str:
    s = str(node).strip()
    return (s[:80] + "...") if len(s) > 80 else s


def print_report(findings: list):
    print(f"\n{BOLD}{'='*62}{RESET}")
    print(f"{BOLD}   READ REENTRANCY DETECTOR{RESET}")
    print(f"{BOLD}{'='*62}{RESET}")

    if not findings:
        print(f"\n{GREEN}✅  No read reentrancy vulnerabilities found.{RESET}\n")
        return

    print(f"\n{RED}{BOLD}⚠  Found {len(findings)} finding(s){RESET}\n")

    for i, f in enumerate(findings, 1):
        sv = f["stale"]
        print(f"{BOLD}[{i}] READ REENTRANCY{RESET}")

        # Condition 1
        print(f"  {'Contract':<16}: {sv['contract'].name}")
        print(f"  {'Function':<16}: {sv['function'].name}()")
        print(f"  {'External call':<16}: {node_str(sv['call_node'])}")
        print(f"  {'State write':<16}: {node_str(sv['write_node'])}  ← after call (stale)")
        print()

        # Condition 2
        print(f"  {'Stale var':<16}: {sv['variable'].name}  is readable via → {f['readable_via']}")
        if f.get("reader_fn"):
            print(f"  {'Read node':<16}: {node_str(f['read_node'])}")
        print()

        print(f"  {'Attack':<16}: attacker's receive() calls {f['readable_via'].split('(')[0]}()")
        print(f"  {'':<16}  gets stale {sv['variable'].name} during callback window")
        print()
        print(f"  {'Fix':<16}: write {sv['variable'].name} = 0 BEFORE the external call")
        print(f"  {'-'*58}")
        print()


def print_json(findings: list):
    out = []
    for f in findings:
        sv = f["stale"]
        entry = {
            "stale_variable":  sv["variable"].name,
            "contract":        sv["contract"].name,
            "writer_function": sv["function"].name,
            "call_node":       node_str(sv["call_node"]),
            "write_node":      node_str(sv["write_node"]),
            "readable_via":    f["readable_via"],
        }
        if f.get("reader_fn"):
            entry["reader_function"] = f["reader_fn"].name
            entry["read_node"]       = node_str(f["read_node"])
        out.append(entry)
    print(json.dumps(out, indent=2))


# ──────────────────────────────────────────────────────────────
#  Entry point
# ──────────────────────────────────────────────────────────────

def collect_sol(path: str) -> list:
    if os.path.isfile(path):
        return [path]
    return [
        os.path.join(r, f)
        for r, _, files in os.walk(path)
        for f in files if f.endswith(".sol")
    ]


def main():
    parser = argparse.ArgumentParser(description="Read Reentrancy Detector")
    parser.add_argument("target", help=".sol file or folder")
    parser.add_argument("--json", action="store_true", help="output as JSON")
    parser.add_argument("--solc", default="solc",     help="path to solc binary")
    args = parser.parse_args()

    files = collect_sol(args.target)
    if not files:
        print(f"[error] no .sol files at: {args.target}")
        sys.exit(1)

    all_findings = []

    for f in files:
        print(f"[*] {f}")
        try:
            sl       = Slither(f, solc=args.solc)
            stale    = find_stale_vars(sl)
            findings = find_readable(sl, stale)
            all_findings.extend(findings)
            print(f"    contracts : {len(sl.contracts)}")
            print(f"    stale vars: {len(stale)}")
            print(f"    findings  : {len(findings)}")
        except Exception as e:
            print(f"    [error] {e}")

    if args.json:
        print_json(all_findings)
    else:
        print_report(all_findings)

    sys.exit(1 if all_findings else 0)


if __name__ == "__main__":
    main()