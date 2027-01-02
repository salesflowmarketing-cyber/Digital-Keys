"""Pytest wrapper so `pytest tests/` actually runs the agent-flow checks.

test_agent_flow.py is a standalone script with its own main() and check()
helper, so pytest collects nothing from it. This shim runs it as a subprocess
and fails on a non-zero exit, so the contract is covered by the normal gate.
"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def test_agent_flow_script_passes():
    script = os.path.join(HERE, "test_agent_flow.py")
    result = subprocess.run(
        [sys.executable, script],
        capture_output=True, text=True, timeout=300,
    )
    assert result.returncode == 0, (
        "agent-flow checks failed\n"
        f"--- stdout ---\n{result.stdout[-3000:]}\n"
        f"--- stderr ---\n{result.stderr[-2000:]}"
    )
    # belt and braces: the script prints its own tally
    assert "checks passed" in result.stdout, result.stdout[-1500:]
