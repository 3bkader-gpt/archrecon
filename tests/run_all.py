"""
Universal Test Runner for ArchRecon Test Suites (Phases 1-4)
Runs each comprehensive test module, prints detailed telemetry, and exits with code 0 on complete pass.
"""

import sys
import unittest
from pathlib import Path

# Ensure root in path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

# Import test classes directly
from tests.test_phase1 import TestPhase1Comprehensive
from tests.test_phase2 import TestPhase2Comprehensive
from tests.test_phase3 import TestPhase3Comprehensive
from tests.test_phase4 import TestPhase4Comprehensive
from tests.test_phase5 import TestPhase5Comprehensive
from tests.test_phase6_p0_fixes import TestP0Fixes
from tests.test_phase6_p1_fixes import TestP1Fixes
from tests.test_phase6_p2_p3_fixes import TestP2P3Fixes
from tests.test_phase6_agent_loop import TestPhase6AgentLoop
from tests.test_phase6_tool_calling_stress import TestToolCallingViolentStress
from tests.test_alert_gatekeeper import TestAlertGatekeeper
from tests.test_audit_remediations import TestAuditRemediations
from tests.test_phase7_critic_and_403_oracle import TestPhase7CriticAnd403Oracle
from tests.test_phase8_secretsieve_memory_playbooks import TestPhase8SecretSieveMemoryPlaybooks
from tests.test_phase9_hot_watch_routing_drafts import TestPhase9HotWatchRoutingDrafts
from tests.test_phase10_security_hardening import TestPhase10SecurityHardening
from tests.test_phase11_scope_intel import TestPhase11ScopeIntel
from tests.test_phase12_recon_fingerprints import TestPhase12ReconFingerprints
from tests.test_phase13_postman_sourcemap_mobile import TestPhase13PostmanSourcemapMobile
from tests.test_phase14_rest_reasoner_workflow import TestPhase14RestReasonerWorkflow
from tests.test_phase15_mapping_testing_mcp import TestPhase15MappingTestingMCP
from tests.test_archhunter_bridge import TestArchHunterBridge
from tests.test_phase16_feedback_loop import TestPhase16FeedbackLoop
from tests.test_phase17_exechawk_upgrades import TestPhase17ExecHawkUpgrades


def main():
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()

    suite.addTests(loader.loadTestsFromTestCase(TestPhase1Comprehensive))
    suite.addTests(loader.loadTestsFromTestCase(TestPhase2Comprehensive))
    suite.addTests(loader.loadTestsFromTestCase(TestPhase3Comprehensive))
    suite.addTests(loader.loadTestsFromTestCase(TestPhase4Comprehensive))
    suite.addTests(loader.loadTestsFromTestCase(TestPhase5Comprehensive))
    suite.addTests(loader.loadTestsFromTestCase(TestP0Fixes))
    suite.addTests(loader.loadTestsFromTestCase(TestP1Fixes))
    suite.addTests(loader.loadTestsFromTestCase(TestP2P3Fixes))
    suite.addTests(loader.loadTestsFromTestCase(TestPhase6AgentLoop))
    suite.addTests(loader.loadTestsFromTestCase(TestToolCallingViolentStress))
    suite.addTests(loader.loadTestsFromTestCase(TestAlertGatekeeper))
    suite.addTests(loader.loadTestsFromTestCase(TestAuditRemediations))
    suite.addTests(loader.loadTestsFromTestCase(TestPhase7CriticAnd403Oracle))
    suite.addTests(loader.loadTestsFromTestCase(TestPhase8SecretSieveMemoryPlaybooks))
    suite.addTests(loader.loadTestsFromTestCase(TestPhase9HotWatchRoutingDrafts))
    suite.addTests(loader.loadTestsFromTestCase(TestPhase10SecurityHardening))
    suite.addTests(loader.loadTestsFromTestCase(TestPhase11ScopeIntel))
    suite.addTests(loader.loadTestsFromTestCase(TestPhase12ReconFingerprints))
    suite.addTests(loader.loadTestsFromTestCase(TestPhase13PostmanSourcemapMobile))
    suite.addTests(loader.loadTestsFromTestCase(TestPhase14RestReasonerWorkflow))
    suite.addTests(loader.loadTestsFromTestCase(TestPhase15MappingTestingMCP))
    suite.addTests(loader.loadTestsFromTestCase(TestArchHunterBridge))
    suite.addTests(loader.loadTestsFromTestCase(TestPhase16FeedbackLoop))
    suite.addTests(loader.loadTestsFromTestCase(TestPhase17ExecHawkUpgrades))

    runner = unittest.TextTestRunner(verbosity=2)
    print("\n=======================================================")
    print("🚀 ARCHRECON COMPREHENSIVE TEST SUITE (PHASES 1 - 17)")
    print("=======================================================\n")
    result = runner.run(suite)

    print("\n=======================================================")
    print(f"📊 Total Tests Executed: {result.testsRun}")
    print(f"✅ Passed: {result.testsRun - len(result.failures) - len(result.errors)}")
    print(f"❌ Failures: {len(result.failures)}")
    print(f"⚠️ Errors: {len(result.errors)}")
    print("=======================================================\n")

    sys.exit(0 if result.wasSuccessful() else 1)


if __name__ == "__main__":
    main()
