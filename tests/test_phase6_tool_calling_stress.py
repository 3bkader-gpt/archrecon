"""
ArchRecon Violent Stress Test Suite for Tool Calling & Agentic Loop (Phase 6).
Rigorously stress-tests:
  1. Tool Dispatcher Resiliency (Hallucinated kwargs, alias translation, raw strings, malformed types).
  2. Functional execution of all 8 offensive tools (shell piping, python, http probing, fuzzing, cors, js, memory, hypothesis).
  3. Multi-turn AgentBrain ReAct loop with multi-tool calling, text-based tool call fallbacks, and circuit breaker.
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
    dispatch_tool,
    TOOL_REGISTRY,
    get_tool_schemas,
    run_shell_command,
    http_probe,
    fuzz_parameters,
    enumerate_subdomains,
    check_cors_policy,
    analyze_javascript,
    query_memory,
    generate_hypothesis
)
from ai.agent_loop import (
    AgentBrain,
    AgentReport
)
from ai.memory_store import MemoryStore


class TestToolCallingViolentStress(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="tool_stress_"))
        self.db_path = self.tmp_dir / "stress_memory.db"
        self.memory = MemoryStore(self.db_path)
        # Ensure unrestricted execution mode for shell tests
        self._orig_mode = os.environ.get("ARCHRECON_EXECUTION_MODE")
        os.environ["ARCHRECON_EXECUTION_MODE"] = "unrestricted"

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)
        if self._orig_mode is not None:
            os.environ["ARCHRECON_EXECUTION_MODE"] = self._orig_mode
        else:
            os.environ.pop("ARCHRECON_EXECUTION_MODE", None)

    # =========================================================================
    # 1. DISPATCHER RESILIENCY UNDER ADVERSARIAL & HALLUCINATED ARGUMENTS
    # =========================================================================

    def test_dispatcher_prunes_hallucinated_kwargs_across_all_tools(self):
        """Every tool must survive hallucinated kwargs (reasoning, thought, notes, etc.) without TypeError."""
        adversarial_noise = {
            "reasoning": "I think this is vulnerable to IDOR",
            "thought": "Let us inspect the response headers",
            "notes": "Previous step revealed 403 status",
            "extra_hallucination_123": True,
            "confidence": 0.99
        }

        # 1. run_shell_command
        args = {"command": 'python -c "print(\'shell_ok\')"', **adversarial_noise}
        res = dispatch_tool("run_shell_command", args)
        self.assertEqual(res.get("status"), "ok")
        self.assertIn("shell_ok", res.get("stdout", ""))

        # 2. generate_hypothesis
        args = {"target_url": "https://api.corp.internal/v2", "findings_so_far": ["403 forbidden"], **adversarial_noise}
        res = dispatch_tool("generate_hypothesis", args)
        self.assertEqual(res.get("status"), "ok")

        # 3. check_cors_policy (mocked network)
        with patch("requests.options") as mock_opt:
            mock_opt.return_value = MagicMock(headers={})
            args = {"url": "https://api.corp.internal", **adversarial_noise}
            res = dispatch_tool("check_cors_policy", args)
            self.assertEqual(res.get("status"), "ok")

        # 4. analyze_javascript (mocked network)
        with patch("requests.get") as mock_get:
            mock_get.return_value = MagicMock(text="var endpoint = '/api/v1/users';")
            args = {"url": "https://api.corp.internal/app.js", **adversarial_noise}
            res = dispatch_tool("analyze_javascript", args)
            self.assertEqual(res.get("status"), "ok")
            self.assertIn("/api/v1/users", res.get("endpoints_found", []))

        # 5. query_memory
        args = {"query": "auth", "db_path": str(self.db_path), **adversarial_noise}
        res = dispatch_tool("query_memory", args)
        self.assertEqual(res.get("status"), "ok")

    def test_dispatcher_alias_translation(self):
        """Verify LLM aliases like cmd, target, params, findings are translated correctly."""
        # cmd -> command
        res = dispatch_tool("run_shell_command", {"cmd": 'python -c "print(7 * 7)"'})
        self.assertEqual(res.get("status"), "ok")
        self.assertIn("49", res.get("stdout", ""))

        # target -> url in analyze_javascript
        with patch("requests.get") as mock_get:
            mock_get.return_value = MagicMock(text="console.log('hi');")
            res = dispatch_tool("analyze_javascript", {"target": "https://api.corp/script.js"})
            self.assertEqual(res.get("status"), "ok")

        # params -> param_names in fuzz_parameters
        with patch("requests.get") as mock_get:
            mock_get.return_value = MagicMock(status_code=200, content=b"OK" * 50, text="OK response")
            res = dispatch_tool("fuzz_parameters", {"url": "https://api.corp/profile", "params": ["id"]})
            self.assertEqual(res.get("status"), "ok")
            self.assertIn("id", res.get("params_tested", []))

        # findings -> findings_so_far in generate_hypothesis
        res = dispatch_tool("generate_hypothesis", {
            "target": "https://api.corp/graphql",
            "findings": ["graphql endpoint discovered"]
        })
        self.assertEqual(res.get("status"), "ok")
        vectors = [h["attack_vector"] for h in res.get("hypotheses", [])]
        self.assertIn("bola_idor_graphql", vectors)

    def test_dispatcher_raw_string_argument_recovery(self):
        """When LLM passes a raw string instead of a dictionary, dispatcher recovers gracefully."""
        # Raw string command
        res = dispatch_tool("run_shell_command", 'python -c "print(\'raw_string_ok\')"')
        self.assertEqual(res.get("status"), "ok")
        self.assertIn("raw_string_ok", res.get("stdout", ""))

        # Raw string URL for analyze_javascript
        with patch("requests.get") as mock_get:
            mock_get.return_value = MagicMock(text="var secret = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.t-ID';")
            res = dispatch_tool("analyze_javascript", "https://api.corp/bundle.js")
            self.assertEqual(res.get("status"), "ok")

    def test_dispatcher_malformed_types_coercion(self):
        """Verify coercion of string lists, string booleans, string timeouts, and URL schemes."""
        # param_names passed as single string "id,token,userId"
        with patch("requests.get") as mock_get:
            mock_get.return_value = MagicMock(status_code=404, content=b"")
            res = dispatch_tool("fuzz_parameters", {
                "base_url": "api.corp/data",  # Missing https://
                "param_names": "id,token,userId",
                "timeout": "5",
                "delay_ms": "0"
            })
            self.assertEqual(res.get("status"), "ok")
            self.assertEqual(res.get("params_tested"), ["id", "token", "userId"])
            self.assertTrue(res.get("base_url").startswith("https://"))

        # findings_so_far passed as single string
        res = dispatch_tool("generate_hypothesis", {
            "target_url": "api.corp/v3/users",
            "findings_so_far": "Spring Boot Actuator detected\nMultiple 403s"
        })
        self.assertEqual(res.get("status"), "ok")
        vectors = [h["attack_vector"] for h in res.get("hypotheses", [])]
        self.assertIn("cloud_credential_exposure", vectors)
        self.assertIn("mass_assignment", vectors)

    def test_query_memory_safe_with_missing_or_none_db_path(self):
        """query_memory must not raise TypeError when db_path is None or missing."""
        res = dispatch_tool("query_memory", {"query": "credentials", "db_path": None})
        self.assertEqual(res.get("status"), "not_found")
        self.assertEqual(res.get("count"), 0)

        res2 = dispatch_tool("query_memory", {"query": "secret"})
        self.assertEqual(res2.get("status"), "not_found")

    # =========================================================================
    # 2. FUNCTIONAL OFFENSIVE TOOL EXECUTION
    # =========================================================================

    def test_run_shell_command_python_and_piping(self):
        """Verify shell piping and Python execution in unrestricted mode."""
        # Shell pipe test
        cmd = 'python -c "print(\'offensive_recon\')" | python -c "import sys; print(sys.stdin.read().strip().upper())"'
        res = run_shell_command(cmd)
        self.assertEqual(res["status"], "ok")
        self.assertIn("OFFENSIVE_RECON", res["stdout"])

    def test_run_shell_command_timeout_handling(self):
        """run_shell_command returns status 'timeout' without hanging."""
        cmd = 'python -c "import time; time.sleep(10)"'
        res = run_shell_command(cmd, timeout=1)
        self.assertEqual(res["status"], "timeout")

    def test_http_probe_methods_and_connection_error(self):
        """http_probe handles methods and surfaces clean errors without crashing."""
        # Network connection error
        res = http_probe("https://127.0.0.1:59999/nonexistent", timeout=1)
        self.assertEqual(res["status"], "error")
        self.assertIn("error", res)

        # Successful mocked probe
        with patch("requests.request") as mock_req:
            mock_req.return_value = MagicMock(
                status_code=200,
                headers={"X-Server": "Werkzeug"},
                text='{"users": [1, 2, 3]}',
                content=b'{"users": [1, 2, 3]}'
            )
            res2 = http_probe("http://api.internal/users", method="post", headers={"Content-Type": "application/json"})
            self.assertEqual(res2["status"], "ok")
            self.assertEqual(res2["status_code"], 200)
            self.assertIn("X-Server", res2["response_headers"])

    def test_check_cors_policy_vulnerability_detection(self):
        """check_cors_policy identifies origin reflection with credentials."""
        with patch("requests.options") as mock_opt:
            mock_opt.return_value = MagicMock(
                headers={
                    "Access-Control-Allow-Origin": "https://evil.com",
                    "Access-Control-Allow-Credentials": "true"
                }
            )
            res = check_cors_policy("https://api.vulnerable.corp/account")
            self.assertEqual(res["status"], "ok")
            self.assertEqual(res["verdict"], "VULNERABLE")
            self.assertGreater(len(res["vulnerabilities"]), 0)

    def test_analyze_javascript_entropy_and_jwt_extraction(self):
        """analyze_javascript finds high entropy tokens, endpoints, and JWTs."""
        js_code = """
        const API_URL = '/api/v2/auth/login';
        const INTERNAL_GRAPHQL = '/graphql/v1';
        const AWS_KEY = 'AKIAIOSFODNN7EXAMPLE12345';
        const token = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
        """
        with patch("requests.get") as mock_get:
            mock_get.return_value = MagicMock(text=js_code)
            res = analyze_javascript("https://cdn.target.corp/app.js")
            self.assertEqual(res["status"], "ok")
            self.assertIn("/api/v2/auth/login", res["endpoints_found"])
            self.assertIn("/graphql/v1", res["endpoints_found"])
            self.assertGreater(len(res["high_entropy_secrets"]), 0)
            self.assertGreater(len(res["jwt_tokens"]), 0)

    def test_query_memory_live_sqlite_fts5(self):
        """query_memory searches live SQLite FTS5 database."""
        self.memory.save_intel(
            target_url="https://staging.corp.com/api",
            root_domain="corp.com",
            program_handle="corp",
            status_code=200,
            server="nginx",
            tech_stack=["Spring Boot", "Java"],
            summary="Spring Boot actuator exposure",
            endpoints=["/api/v1/debug", "/actuator/env"]
        )
        res = query_memory(program_handle="corp", db_path=str(self.db_path), query="Spring")
        self.assertEqual(res["status"], "ok")
        self.assertGreaterEqual(res["count"], 1)

    # =========================================================================
    # 3. MULTI-TURN AUTONOMOUS AGENT LOOP & TOOL CALLING HARNESS
    # =========================================================================

    def test_agent_brain_multi_step_tool_calling_flow(self):
        """
        Simulate an autonomous multi-step agent session:
        Step 1: Model calls generate_hypothesis
        Step 2: Model calls http_probe
        Step 3: Model calls analyze_javascript
        Step 4: Model outputs FINAL_REPORT
        """
        brain = AgentBrain(max_steps=6)

        step_responses = [
            # Step 1 response: Tool call generate_hypothesis
            {
                "choices": [{
                    "message": {
                        "role": "assistant",
                        "tool_calls": [{
                            "id": "call_1",
                            "function": {
                                "name": "generate_hypothesis",
                                "arguments": json.dumps({
                                    "target_url": "https://target.corp/api",
                                    "findings_so_far": ["JWT detected"]
                                })
                            }
                        }]
                    },
                    "finish_reason": "tool_calls"
                }]
            },
            # Step 2 response: Tool call http_probe
            {
                "choices": [{
                    "message": {
                        "role": "assistant",
                        "tool_calls": [{
                            "id": "call_2",
                            "function": {
                                "name": "http_probe",
                                "arguments": json.dumps({
                                    "url": "https://target.corp/api/v1/auth",
                                    "reasoning": "Probe the auth endpoint"
                                })
                            }
                        }]
                    },
                    "finish_reason": "tool_calls"
                }]
            },
            # Step 3 response: Tool call analyze_javascript
            {
                "choices": [{
                    "message": {
                        "role": "assistant",
                        "tool_calls": [{
                            "id": "call_3",
                            "function": {
                                "name": "analyze_javascript",
                                "arguments": json.dumps({
                                    "url": "https://target.corp/static/bundle.js"
                                })
                            }
                        }]
                    },
                    "finish_reason": "tool_calls"
                }]
            },
            # Step 4 response: Final report
            {
                "choices": [{
                    "message": {
                        "role": "assistant",
                        "content": json.dumps({
                            "FINAL_REPORT": {
                                "verdict": "HIGH",
                                "summary": "Unauthenticated API key leak in client bundle",
                                "attack_chain": ["Discovered bundle.js", "Extracted key", "Validated on /api/v1/auth"],
                                "vulnerabilities": [{
                                    "type": "Information Disclosure",
                                    "url": "https://target.corp/static/bundle.js",
                                    "evidence": "AWS key leaked",
                                    "poc_curl": "curl https://target.corp/api/v1/auth"
                                }],
                                "confidence": 0.95
                            }
                        })
                    },
                    "finish_reason": "stop"
                }]
            }
        ]

        with patch.object(brain, "_call_with_fallback", side_effect=step_responses):
            with patch("requests.request") as mock_req, patch("requests.get") as mock_get:
                mock_req.return_value = MagicMock(status_code=200, headers={}, text="OK", content=b"OK")
                mock_get.return_value = MagicMock(text="var apiKey = 'AKIAIOSFODNN7EXAMPLE12345';")

                report = brain.investigate(
                    target_url="https://target.corp",
                    initial_signals={"status_code": 200},
                    program_handle="test_prog",
                    db_path=str(self.db_path)
                )

                self.assertIsInstance(report, AgentReport)
                self.assertEqual(report.verdict, "HIGH")
                self.assertEqual(report.confidence, 0.95)
                self.assertEqual(report.total_steps, 4)
                self.assertIn("generate_hypothesis", report.tools_used)
                self.assertIn("http_probe", report.tools_used)
                self.assertIn("analyze_javascript", report.tools_used)
                self.assertTrue(report.is_interesting)

    def test_agent_brain_parallel_tool_calling(self):
        """Model outputs multiple tool calls in a single turn (parallel tool execution)."""
        brain = AgentBrain(max_steps=4)

        parallel_response = {
            "choices": [{
                "message": {
                    "role": "assistant",
                    "tool_calls": [
                        {
                            "id": "call_p1",
                            "function": {
                                "name": "check_cors_policy",
                                "arguments": json.dumps({"url": "https://api.corp/v1"})
                            }
                        },
                        {
                            "id": "call_p2",
                            "function": {
                                "name": "generate_hypothesis",
                                "arguments": json.dumps({"target_url": "https://api.corp", "findings_so_far": []})
                            }
                        }
                    ]
                },
                "finish_reason": "tool_calls"
            }]
        }
        final_response = {
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": '{"FINAL_REPORT": {"verdict": "LOW", "summary": "Tested CORS and hypotheses", "confidence": 0.5}}'
                },
                "finish_reason": "stop"
            }]
        }
        # Continuation Layer: the first premature LOW conclusion is rejected
        # once and the agent is pushed to dig deeper; the second LOW stands.
        second_final_response = {
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": '{"FINAL_REPORT": {"verdict": "LOW", "summary": "Ruled out CORS and hypotheses with live probes", "confidence": 0.6}}'
                },
                "finish_reason": "stop"
            }]
        }

        with patch.object(brain, "_call_with_fallback",
                          side_effect=[parallel_response, final_response, second_final_response]):
            with patch("requests.options") as mock_opt:
                mock_opt.return_value = MagicMock(headers={})
                report = brain.investigate(
                    target_url="https://api.corp",
                    initial_signals={},
                    program_handle="prog"
                )
                self.assertEqual(report.total_steps, 3)
                self.assertEqual(report.verdict, "LOW")
                self.assertIn("check_cors_policy", report.tools_used)
                self.assertIn("generate_hypothesis", report.tools_used)

    def test_agent_brain_text_based_tool_call_fallback(self):
        """When provider returns tool call in text content rather than tool_calls array, agent rescues it."""
        brain = AgentBrain(max_steps=3)

        text_tool_call_response = {
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": '```json\n{"name": "generate_hypothesis", "arguments": {"target_url": "https://api.corp", "findings_so_far": ["403"]}}\n```',
                    "tool_calls": []
                },
                "finish_reason": "stop"
            }]
        }
        final_response = {
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": '{"FINAL_REPORT": {"verdict": "MEDIUM", "summary": "Found 403 mass assignment", "confidence": 0.8}}'
                },
                "finish_reason": "stop"
            }]
        }

        with patch.object(brain, "_call_with_fallback", side_effect=[text_tool_call_response, final_response]):
            report = brain.investigate(
                target_url="https://api.corp",
                initial_signals={},
                program_handle="prog"
            )
            self.assertEqual(report.total_steps, 2)
            self.assertIn("generate_hypothesis", report.tools_used)
            self.assertEqual(report.verdict, "MEDIUM")

    def test_safe_serialize_tool_output_handles_unserializable_objects(self):
        """_safe_serialize_tool_output must not crash on sets, Paths, or complex objects."""
        complex_data = {
            "tool": "complex_tool",
            "status": "ok",
            "domains": {"sub1.corp", "sub2.corp"},
            "path": Path("C:/recon/test"),
            "stdout": "Normal output"
        }
        res = AgentBrain._safe_serialize_tool_output(complex_data)
        self.assertIsInstance(res, str)
        parsed = json.loads(res)
        self.assertIn("domains", parsed)
        self.assertIn("path", parsed)


if __name__ == "__main__":
    unittest.main(verbosity=2)
