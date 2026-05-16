#!/usr/bin/env python3
"""
Read Reentrancy Detector
========================
Pattern we detect:

  In any function:
    1. external call happens
    2. state variable written AFTER that call  →  variable is STALE

  Anywhere in codebase:
    3. any public/external function READS that stale variable
       (direct read OR via public getter call like vault.balances(user))
    →  READ REENTRANCY

No scoring. Just pattern matching.

Usage:
    python3 read_reentrancy.py ./VulnerableSystem.sol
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
    """Node contains an external call (any kind)."""
    for ir in node.irs:
        if isinstance(ir, (HighLevelCall, LowLevelCall, Transfer, Send)):
            return True
    return False


def ordered_nodes(fn) -> list:
    """Correct execution order via dominance tree."""
    try:
        return fn.nodes_ordered_dominators
    except Exception:
        return fn.nodes


def vars_read_in_node(node) -> set:
    """
    Get all state variables read in a node.
    Covers two cases:
      1. Direct read:   balances[user]
                        → node.state_variables_read
      2. Getter call:   vault.balances(user)  (public state var called externally)
                        → HighLevelCall where .function is a StateVariable
    """
    reads = set(node.state_variables_read)

    for ir in node.irs:
        if isinstance(ir, HighLevelCall):
            # If the called "function" is actually a StateVariable → it's a getter read
            if isinstance(ir.function, StateVariable):
                reads.add(ir.function)

    return reads


# ──────────────────────────────────────────────────────────────
#  Step 1 — Find stale variables
#  (state vars written AFTER an external call)
# ──────────────────────────────────────────────────────────────

def find_stale_vars(slither) -> list:
    """
    Returns list of:
      {variable, contract, function, call_node, write_node}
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
#  Step 2 — Find readers of stale variables
# ──────────────────────────────────────────────────────────────

def find_readers(slither, stale_vars: list) -> list:
    """
    For each stale variable, find every public/external function
    (in any contract) that reads it — directly or via getter call.
    """
    stale_map = {sv["variable"]: sv for sv in stale_vars}

    findings = []
    seen = set()

    for contract in slither.contracts:
        for fn in contract.functions:

            if fn.visibility not in ("public", "external"):
                continue

            for node in fn.nodes:
                node_writes = set(node.state_variables_written)

                for var in vars_read_in_node(node):

                    if var not in stale_map:
                        continue

                    stale = stale_map[var]

                    # Skip: same function is both writer and reader
                    if fn == stale["function"]:
                        continue

                    # Skip: node reads AND writes same var → e.g. balances += value
                    # That's a write operation, not an exploit read
                    if var in node_writes:
                        continue

                    key = (
                        stale["function"].canonical_name,
                        fn.canonical_name,
                        var.name,
                    )
                    if key in seen:
                        continue
                    seen.add(key)

                    findings.append({
                        "stale":            stale,
                        "reader_contract":  contract,
                        "reader_function":  fn,
                        "read_node":        node,
                    })

    return findings


# ──────────────────────────────────────────────────────────────
#  Output
# ──────────────────────────────────────────────────────────────

def node_str(node) -> str:
    s = str(node).strip()
    return (s[:80] + "...") if len(s) > 80 else s


def print_report(findings: list):
    SEV = {
        "CRITICAL": "\033[91m", "HIGH": "\033[93m",
        "MEDIUM":   "\033[94m", "LOW":  "\033[37m",
    }
    BOLD  = "\033[1m"
    GREEN = "\033[92m"
    RESET = "\033[0m"

    print(f"\n{BOLD}{'='*62}{RESET}")
    print(f"{BOLD}   READ REENTRANCY DETECTOR{RESET}")
    print(f"{BOLD}{'='*62}{RESET}")

    if not findings:
        print(f"\n{GREEN}✅  No read reentrancy vulnerabilities found.{RESET}\n")
        return

    print(f"\n{BOLD}⚠  Found {len(findings)} finding(s){RESET}\n")

    for i, f in enumerate(findings, 1):
        stale = f["stale"]
        print(f"{BOLD}[{i}] READ REENTRANCY{RESET}")
        print(f"  {'Stale Var':<16}: {stale['variable'].name}  (in {stale['contract'].name})")
        print()
        print(f"  {'Writer':<16}: {stale['contract'].name}.{stale['function'].name}()")
        print(f"  {'  call':<16}: {node_str(stale['call_node'])}")
        print(f"  {'  write after':<16}: {node_str(stale['write_node'])}  ← too late")
        print()
        print(f"  {'Reader':<16}: {f['reader_contract'].name}.{f['reader_function'].name}()")
        print(f"  {'  reads':<16}: {node_str(f['read_node'])}")
        print()
        print(f"  {'Fix':<16}: move  {stale['variable'].name} = 0  BEFORE the external call")
        print(f"  {'-'*58}")
        print()


def print_json(findings: list):
    out = []
    for f in findings:
        stale = f["stale"]
        out.append({
            "stale_variable":  stale["variable"].name,
            "writer_contract": stale["contract"].name,
            "writer_function": stale["function"].name,
            "call_node":       node_str(stale["call_node"]),
            "write_node":      node_str(stale["write_node"]),
            "reader_contract": f["reader_contract"].name,
            "reader_function": f["reader_function"].name,
            "read_node":       node_str(f["read_node"]),
        })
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
            findings = find_readers(sl, stale)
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