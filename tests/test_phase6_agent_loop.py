"""
ArchRecon Test Suite: Phase 6 Autonomous Agent Loop Harness (Finding P3-4)
Comprehensive test harness covering:
  - Tool schema definitions and JSON schema conformance
  - Tool execution and dispatcher routing
  - Agent brain ReAct loop and loop circuit breaker
  - Structured FINAL_REPORT extraction and AgentReport synthesis
  - AutonomousAgentOrchestrator persistence and Telegram alert dispatch
"""

import os
import sys
import json
import unittest
import tempfile
import shutil
from pathlib import Path
from unittest.mock import patch, MagicMock

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ai.agent_tools import (
    get_tool_schemas,
    dispatch_tool,
    TOOL_REGISTRY,
    generate_hypothesis
)
from ai.agent_loop import (
    AgentBrain,
    AgentReport,
    AutonomousAgentOrchestrator
)


class TestPhase6AgentLoop(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="test_phase6_"))

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    # -------------------------------------------------------------------------
    # 1. TOOL SCHEMA CONFORMANCE
    # -------------------------------------------------------------------------
    def test_tool_schemas_specification(self):
        """Verify all registered tools have valid OpenAI-style function schemas."""
        schemas = get_tool_schemas()
        self.assertGreaterEqual(len(schemas), 6)

        expected_tools = {
            "run_shell_command", "http_probe", "fuzz_parameters",
            "enumerate_subdomains", "check_cors_policy", "analyze_javascript",
            "query_memory", "generate_hypothesis"
        }
        found_names = {s["name"] for s in schemas}
        for name in expected_tools:
            self.assertIn(name, found_names, f"Expected tool schema '{name}' not found")

        for s in schemas:
            self.assertIn("name", s)
            self.assertIn("description", s)
            self.assertIn("parameters", s)
            self.assertEqual(s["parameters"]["type"], "object")
            self.assertIn("properties", s["parameters"])

    # -------------------------------------------------------------------------
    # 2. TOOL DISPATCHING
    # -------------------------------------------------------------------------
    def test_dispatch_tool_unknown_tool(self):
        """Dispatching an unregistered tool returns structured unknown_tool error."""
        res = dispatch_tool("nonexistent_hack_tool", {"arg": "val"})
        self.assertEqual(res["status"], "unknown_tool")

    def test_generate_hypothesis_heuristics(self):
        """Verify hypothesis generator returns targeted offensive hypotheses."""
        res = generate_hypothesis(
            target_url="https://api.example.com/v2/users",
            findings_so_far=["403 Forbidden on /admin", "JWT token found in script"]
        )
        self.assertEqual(res["status"], "ok")
        self.assertGreater(res["count"], 0)
        vectors = [h["attack_vector"] for h in res["hypotheses"]]
        self.assertIn("jwt_algorithm_confusion", vectors)
        self.assertIn("api_version_downgrade", vectors)
        self.assertIn("mass_assignment", vectors)

    # -------------------------------------------------------------------------
    # 3. AGENT BRAIN CIRCUIT BREAKER & REPORT EXTRACTION
    # -------------------------------------------------------------------------
    def test_agent_brain_circuit_breaker_halts_infinite_loops(self):
        """Verify circuit breaker returns warning when agent repeats the exact same tool call."""
        brain = AgentBrain(max_steps=5)

        # Mock API returning the exact same tool call 3 times in a row
        repeated_tool_call = {
            "choices": [{
                "message": {
                    "role": "assistant",
                    "tool_calls": [{
                        "id": "call_1",
                        "function": {
                            "name": "http_probe",
                            "arguments": json.dumps({"url": "https://target.corp/api"})
                        }
                    }]
                },
                "finish_reason": "tool_calls"
            }]
        }

        with patch.object(brain, "_call_with_fallback", return_value=repeated_tool_call):
            with patch("ai.agent_loop.dispatch_tool") as mock_dispatch:
                mock_dispatch.return_value = {"tool": "http_probe", "status": "ok"}
                report = brain.investigate(
                    target_url="https://target.corp",
                    initial_signals={"status_code": 200},
                    program_handle="test_prog"
                )
                self.assertIsNotNone(report)
                # After 2 repeats, circuit breaker should prevent further real dispatches
                self.assertLessEqual(mock_dispatch.call_count, 2)

    def test_agent_report_data_model_and_interesting_flag(self):
        """Verify AgentReport correctly flags high/critical verdicts as interesting."""
        critical_report = AgentReport(
            data={
                "verdict": "CRITICAL",
                "summary": "Full authentication bypass via forged JWT token",
                "confidence": 0.95,
                "vulnerabilities": [{
                    "type": "Authentication Bypass",
                    "url": "https://api.target.corp/admin",
                    "evidence": "Status 200 with admin profile data",
                    "poc_curl": "curl -H 'Authorization: Bearer ...' https://api.target.corp/admin"
                }],
                "attack_chain": ["Discovered /admin", "Forged alg:none token", "Accessed admin data"]
            },
            target_url="https://api.target.corp",
            steps_taken=4
        )
        self.assertTrue(critical_report.is_interesting)
        d = critical_report.to_dict()
        self.assertEqual(d["verdict"], "CRITICAL")
        self.assertEqual(d["confidence"], 0.95)

        low_report = AgentReport(
            data={"verdict": "LOW", "summary": "Missing security headers", "confidence": 0.8},
            target_url="https://static.target.corp",
            steps_taken=2
        )
        self.assertFalse(low_report.is_interesting)

    # -------------------------------------------------------------------------
    # 3b. CONTINUATION LAYER (DEEP DIVING ENFORCEMENT)
    # -------------------------------------------------------------------------
    def test_continuation_layer_forces_deeper_investigation(self):
        """A premature LOW FINAL_REPORT must be rejected once; the agent escalates after the nudge."""
        brain = AgentBrain(max_steps=6)

        premature = {
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": '{"FINAL_REPORT": {"verdict": "LOW", "summary": "nothing found", "confidence": 0.4}}'
                },
                "finish_reason": "stop"
            }]
        }
        escalated = {
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": '{"FINAL_REPORT": {"verdict": "HIGH", "summary": "Actuator env leak verified", "confidence": 0.9, "vulnerabilities": [{"type": "Info Disclosure", "url": "https://t.corp/actuator/env", "evidence": "DB creds in response"}]}}'
                },
                "finish_reason": "stop"
            }]
        }

        with patch.object(brain, "_call_with_fallback", side_effect=[premature, escalated]) as mock_api:
            report = brain.investigate(
                target_url="https://t.corp",
                initial_signals={"status_code": 200},
                program_handle="p"
            )
            self.assertEqual(report.verdict, "HIGH")
            self.assertEqual(mock_api.call_count, 2)

    def test_continuation_layer_accepts_conclusion_after_one_nudge(self):
        """The second LOW conclusion after a single nudge is accepted — no infinite pushing."""
        brain = AgentBrain(max_steps=6)

        low = {
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": '{"FINAL_REPORT": {"verdict": "LOW", "summary": "tested all leads", "confidence": 0.6}}'
                },
                "finish_reason": "stop"
            }]
        }

        with patch.object(brain, "_call_with_fallback", side_effect=[low, json.loads(json.dumps(low))]):
            report = brain.investigate(
                target_url="https://t.corp",
                initial_signals={"status_code": 200},
                program_handle="p"
            )
            self.assertEqual(report.verdict, "LOW")
            self.assertEqual(report.total_steps, 2)

    def test_continuation_layer_does_not_nudge_high_reports(self):
        """HIGH/CRITICAL verdicts pass straight through without a nudge."""
        brain = AgentBrain(max_steps=6)

        high = {
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": '{"FINAL_REPORT": {"verdict": "HIGH", "summary": "verified IDOR", "confidence": 0.85, "vulnerabilities": [{"type": "IDOR", "url": "https://t.corp/u/1", "evidence": "other user data"}]}}'
                },
                "finish_reason": "stop"
            }]
        }

        with patch.object(brain, "_call_with_fallback", side_effect=[high]) as mock_api:
            report = brain.investigate(
                target_url="https://t.corp",
                initial_signals={"status_code": 200},
                program_handle="p"
            )
            self.assertEqual(report.verdict, "HIGH")
            self.assertEqual(mock_api.call_count, 1)

    def test_max_steps_final_synthesis_recovers_report(self):
        """When the step budget is exhausted mid-investigation, one final synthesis call recovers a structured report."""
        brain = AgentBrain(max_steps=2)

        tool_response = {
            "choices": [{
                "message": {
                    "role": "assistant",
                    "tool_calls": [{
                        "id": "call_s1",
                        "function": {
                            "name": "http_probe",
                            "arguments": json.dumps({"url": "https://t.corp/actuator/env"})
                        }
                    }]
                },
                "finish_reason": "tool_calls"
            }]
        }
        synthesis_response = {
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": '{"FINAL_REPORT": {"verdict": "MEDIUM", "summary": "Actuator reachable unauthenticated", "confidence": 0.75}}'
                },
                "finish_reason": "stop"
            }]
        }

        with patch.object(brain, "_call_with_fallback",
                          side_effect=[tool_response, tool_response, synthesis_response]):
            with patch("ai.agent_loop.dispatch_tool") as mock_dispatch:
                mock_dispatch.return_value = {"tool": "http_probe", "status": "ok"}
                report = brain.investigate(
                    target_url="https://t.corp",
                    initial_signals={"status_code": 200},
                    program_handle="p"
                )
                self.assertEqual(report.verdict, "MEDIUM")
                self.assertIn("http_probe", report.tools_used)

    # -------------------------------------------------------------------------
    # 4. AUTONOMOUS AGENT ORCHESTRATOR
    # -------------------------------------------------------------------------
    def test_autonomous_orchestrator_persists_and_alerts(self):
        """Verify AutonomousAgentOrchestrator writes reports and dispatches alert."""
        mock_brain = MagicMock()
        mock_report = AgentReport(
            data={
                "verdict": "HIGH",
                "summary": "IDOR allowing horizontal account takeover on /api/v1/user/101",
                "confidence": 0.9,
                "attack_chain": ["Fuzzed id param", "Received user 101 records"],
                "vulnerabilities": [{
                    "type": "IDOR",
                    "url": "https://target.corp/api/v1/user/101",
                    "evidence": "User data leak",
                    "poc_curl": "curl https://target.corp/api/v1/user/101"
                }],
                "recommended_title": "IDOR on user endpoint"
            },
            target_url="https://target.corp",
            steps_taken=5
        )
        mock_brain.investigate.return_value = mock_report

        orch = AutonomousAgentOrchestrator(
            program_handle="agent_prog",
            output_dir=self.tmp_dir,
            agent_brain=mock_brain
        )

        with patch("common.tg") as mock_tg:
            res = orch.run_agent_on_target(
                target_url="https://target.corp",
                signals={"status_code": 200},
                priority_score=8.5
            )

            self.assertEqual(res, mock_report)
            # 1. Reports jsonl created
            self.assertTrue(orch.reports_file.exists())
            ledger_lines = orch.reports_file.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(ledger_lines), 1)
            record = json.loads(ledger_lines[0])
            self.assertEqual(record["verdict"], "HIGH")

            # 2. Markdown summary appended
            report_md = self.tmp_dir / "ai_recon_report.md"
            self.assertTrue(report_md.exists())
            self.assertIn("AGENT [HIGH]", report_md.read_text(encoding="utf-8"))

            # 3. Telegram alert fired
            self.assertTrue(mock_tg.called)


if __name__ == "__main__":
    unittest.main(verbosity=2)
