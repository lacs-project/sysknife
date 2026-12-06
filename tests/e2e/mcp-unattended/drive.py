#!/usr/bin/env python3
"""Drive `sysknife --dangerously-skip-approval mcp-server` over stdio against a real daemon.

Runs inside the Ubuntu VM, where the daemon is up. Planning goes through the provider the
environment selects, normally the committed cassette. Prints one PASS/FAIL line per check and
exits non-zero if any check failed. It never reads or prints the provider key.

Started by tests/e2e/mcp-unattended.sh; see docs/contributing/ubuntu-vm-testing.md.
"""
import json
import os
import select
import subprocess
import sys
import time

SYSKNIFE = os.environ.get("SYSKNIFE_BIN", "sysknife")
CEILING = "low"
RECV_TIMEOUT = float(os.environ.get("MCP_RECV_TIMEOUT_SECS", "240"))
results = []


def check(name, ok, detail=""):
    results.append(ok)
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  :: {detail}"), flush=True)


class Server:
    def __init__(self, label):
        env = dict(os.environ)
        env["SYSKNIFE_I_ACCEPT_UNATTENDED_ROOT"] = "1"
        self.label = label
        self.proc = subprocess.Popen(
            [SYSKNIFE, "--dangerously-skip-approval", "--yes", "--max-risk", CEILING, "mcp-server"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=open(f"/tmp/mcp-unattended-{label}.stderr", "w"),
            env=env,
            text=True,
            bufsize=1,
        )
        self.next_id = 1
        self.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                "clientInfo": {"name": "unattended-live", "version": "0"}})
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def send(self, msg):
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()

    def rpc(self, method, params):
        rid = self.next_id
        self.next_id += 1
        self.send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        deadline = time.time() + RECV_TIMEOUT
        while True:
            left = deadline - time.time()
            if left <= 0:
                raise TimeoutError(f"{method}: no reply in {RECV_TIMEOUT}s")
            ready, _, _ = select.select([self.proc.stdout], [], [], left)
            if not ready:
                continue
            line = self.proc.stdout.readline()
            if not line:
                raise EOFError(f"{self.label}: server closed stdout")
            msg = json.loads(line)
            if msg.get("id") == rid:
                return msg

    def call(self, tool, arguments):
        """Return (is_error, text, structured)."""
        reply = self.rpc("tools/call", {"name": tool, "arguments": arguments})
        if "error" in reply:
            return True, json.dumps(reply["error"]), None
        result = reply["result"]
        text = "\n".join(c.get("text", "") for c in result.get("content", []))
        structured = result.get("structuredContent")
        if structured is None:
            try:
                structured = json.loads(text)
            except ValueError:
                structured = None
        return bool(result.get("isError")), text, structured

    def close(self):
        try:
            self.proc.stdin.close()
            self.proc.wait(timeout=10)
        except Exception:
            self.proc.kill()


def need(plan, what):
    """Stop the run when a plan did not come back: every later check would only repeat the cause."""
    if not plan or not plan.get("steps"):
        print(f"stopped: {what} returned no plan", flush=True)
        print(f"checks: {len(results)} run, {results.count(True)} passed, {results.count(False)} failed", flush=True)
        sys.exit(1)


def steps_of(plan):
    return [
        {"transaction_id": s["transaction_id"], "action_name": s["action_name"], "params": s["params"]}
        for s in plan["steps"]
    ]


def history_status(server, tx):
    err, text, data = server.call("sysknife_history", {"limit": 200})
    if err or data is None:
        return None
    rows = data.get("entries") or []
    for row in rows:
        if row.get("transaction_id") == tx:
            return row.get("status")
    return None


a = Server("a")
try:
    listed = a.rpc("tools/list", {})
    execute = next(t for t in listed["result"]["tools"] if t["name"] == "sysknife_execute")
    check("execute schema does not require a receipt",
          "approval_receipt" not in json.dumps(execute["inputSchema"].get("required", [])) and
          "approval_receipt" not in json.dumps(execute["inputSchema"].get("$defs", {}).get("StepToExecute", {}).get("required", [])),
          json.dumps(execute["inputSchema"])[:300])

    # 1. A low step the server planned runs with no receipt.
    err, text, plan = a.call("sysknife_plan", {"intent": "refresh the apt package lists"})
    check("plan low: returned a plan", not err and plan and plan["steps"], text[:300])
    need(plan, "plan low")
    low_steps = steps_of(plan)
    check("plan low: every step is rated low by the daemon",
          bool(low_steps) and all(s["risk_level"] == "low" for s in plan["steps"]),
          json.dumps([s["risk_level"] for s in plan.get("steps", [])]))
    check("plan low: preview carries the unattended declaration",
          bool(plan["steps"]) and all(any("Approved without a human" in w for w in s["warnings"]) for s in plan["steps"]),
          json.dumps([s["warnings"] for s in plan["steps"]])[:400])
    err, text, ran = a.call("sysknife_execute", {"steps": low_steps})
    check("execute low without a receipt: succeeds", not err and ran and all(s["status"] == "succeeded" for s in ran["steps"]), text[:400])
    done_tx = low_steps[0]["transaction_id"]
    check("history shows the executed transaction as succeeded",
          history_status(a, done_tx) == "succeeded", str(history_status(a, done_tx)))

    # 2. A step above the ceiling is planned but never executed.
    err, text, plan_med = a.call("sysknife_plan", {"intent": "install the package cowsay"})
    check("plan medium: returned a plan", not err and plan_med and plan_med["steps"], text[:300])
    need(plan_med, "plan medium")
    risks = [s["risk_level"] for s in plan_med["steps"]]
    check("plan medium: daemon rates at least one step above low", any(r in ("medium", "high") for r in risks), str(risks))
    med_tx = [s["transaction_id"] for s in plan_med["steps"]]
    err, text, _ = a.call("sysknife_execute", {"steps": steps_of(plan_med)})
    check("execute above the ceiling: refused", err and "above the low ceiling" in text, text[:400])
    check("execute above the ceiling: names the manual route", "sysknife approve" in text, text[:400])
    stats = {tx: history_status(a, tx) for tx in med_tx}
    check("above the ceiling: nothing ran", all(s not in ("succeeded", "failed", "running") for s in stats.values()), str(stats))

    # 3. A step the server never planned.
    err, text, _ = a.call("sysknife_execute", {"steps": [
        {"transaction_id": "tx-never-planned", "action_name": "AptUpdate", "params": {}}]})
    check("execute a step it never planned: refused", err and "did not plan" in text, text[:400])

    # 4. Changed params on a planned step.
    err, text, plan2 = a.call("sysknife_plan", {"intent": "refresh the apt package lists"})
    need(plan2, "second plan low")
    steps2 = steps_of(plan2)
    tampered = [dict(s, params={"tampered": True}) for s in steps2]
    err, text, _ = a.call("sysknife_execute", {"steps": tampered})
    check("execute with changed params: refused", err and "differs from what sysknife_plan returned" in text, text[:400])

    # 5. Provenance: a second server on the same daemon did not plan these steps.
    b = Server("b")
    try:
        err, text, _ = b.call("sysknife_execute", {"steps": steps2})
        check("another server on the same daemon refuses a step this one planned", err and "did not plan" in text, text[:400])
    finally:
        b.close()
    err, text, ran2 = a.call("sysknife_execute", {"steps": steps2})
    check("the planning server still runs its own step", not err and ran2 and all(s["status"] == "succeeded" for s in ran2["steps"]), text[:400])
finally:
    a.close()

failed = results.count(False)
print(f"checks: {len(results)} run, {len(results) - failed} passed, {failed} failed", flush=True)
sys.exit(1 if failed else 0)
