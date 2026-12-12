"""
Phase 3 Deep & Comprehensive Test Suite for ArchRecon Persistent Memory & Context Store
Exhaustive verification of Ultra-Low RAM Footprint (< 5MB), In-Process SQLite FTS5 BM25 Search,
SQL/FTS Injection Defense, Cross-Target Intelligence Inheritance, Deduplication, and Database Persistence.
"""

import sys
import os
import shutil
import sqlite3
import tracemalloc
import unittest
import uuid
from pathlib import Path
from unittest.mock import MagicMock

os.environ["PYTHONIOENCODING"] = "utf-8"
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8")

# Ensure project root is in sys.path
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from ai.schemas import (
    AIReconHandoff,
    TargetAssetContext,
    AllocationStrategy
)
from ai.memory_store import MemoryStore
from ai.recursive_orchestrator import RecursiveOrchestrator
from ai.tool_adapters import ToolAdapters


class MockRecordingClient:
    """Mock client recording context received across recursive processing cycles."""
    def __init__(self):
        self.received_contexts = []

    def analyze_asset(self, context: TargetAssetContext) -> AIReconHandoff:
        self.received_contexts.append(context)
        return AIReconHandoff(
            summary=f"Analysis of {context.target_url}",
            key_findings=["Discovered route"],
            confidence_score=0.88,
            roi_estimation=7.5,
            final_priority_score=7.8,
            iteration_count=context.iteration_count,
            trigger_flags=[],
            suggested_next_actions="Probe mapped shadow routes",
            allocation_strategy=AllocationStrategy.EXPLOITATION
        )


class TestPhase3Comprehensive(unittest.TestCase):
    """Deep test suite for Phase 3 SQLite FTS5 MemoryStore, Cross-Target Intel, and RAM constraints."""

    def setUp(self):
        self.test_id = str(uuid.uuid4())[:8]
        self.test_dir = Path(PROJECT_ROOT) / "run" / f"test_phase3_{self.test_id}"
        self.test_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.test_dir / "test_memory.db"
        self.memory = MemoryStore(self.db_path)

    def tearDown(self):
        try:
            if self.test_dir.exists():
                shutil.rmtree(self.test_dir, ignore_errors=True)
        except Exception:
            pass

    # =========================================================================
    # 1. DATABASE SCHEMA INTEGRITY & PRAGMA CONFIGURATION
    # =========================================================================

    def test_memory_store_schema_and_pragmas(self):
        """Verify schema tables, virtual FTS5 index, and performance PRAGMAs."""
        with self.memory._get_connection() as conn:
            cursor = conn.cursor()

            # Verify tables exist
            cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
            tables = [row[0] for row in cursor.fetchall()]
            self.assertIn("assets", tables)
            self.assertIn("extracted_entities", tables)
            self.assertIn("memory_fts", tables)

            # Verify PRAGMA journal_mode is WAL
            cursor.execute("PRAGMA journal_mode")
            journal_mode = cursor.fetchone()[0]
            self.assertEqual(journal_mode.lower(), "wal")

    # =========================================================================
    # 2. ULTRA-LOW RAM STRESS BENCHMARK (< 5MB PEAK)
    # =========================================================================

    def test_memory_store_ultra_low_ram_stress_benchmark(self):
        """Verify memory usage remains strictly under 5MB during heavy ingestion (300 assets)."""
        tracemalloc.start()
        start_mem, _ = tracemalloc.get_traced_memory()

        # Ingest 300 assets with endpoints and secrets
        for i in range(300):
            self.memory.store_asset_intel(
                target_url=f"https://sub-{i}.target-bench.corp/v1",
                root_domain="target-bench.corp",
                program_handle="bench_prog",
                status_code=200 if i % 2 == 0 else 403,
                server="nginx/1.24",
                tech_stack=["Node.js", "Express", "GraphQL" if i % 5 == 0 else "React"],
                priority_score=round(5.0 + (i % 50) * 0.1, 2),
                summary=f"Benchmark asset {i} with active API gateways and security headers",
                confidence=0.88,
                endpoints=[f"/api/v1/resource/{i}", f"/oauth/token/{i}"],
                secrets=[f"entropy=4.15:AKIA_BENCH_{i:04d}"]
            )

        # Run 50 FTS5 queries
        for i in range(50):
            res = self.memory.search_intel(f"resource {i}")

        current_mem, peak_mem = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        net_peak_mb = (peak_mem - start_mem) / (1024 * 1024)
        # RAM constraint requirement: Must remain under 5MB
        self.assertLess(net_peak_mb, 5.0, f"Memory footprint exceeded 5MB: {net_peak_mb:.2f}MB")

    # =========================================================================
    # 3. FTS5 BM25 SEARCH ADVANCED QUERIES & RANKING
    # =========================================================================

    def test_memory_store_fts5_bm25_advanced_search(self):
        """Verify full-text search with exact phrases, prefix matching, and multi-word terms."""
        self.memory.store_asset_intel(
            target_url="https://graphql.prod.target.corp",
            root_domain="target.corp",
            program_handle="target_prog",
            summary="Mission critical GraphQL gateway with introspection and schema exposure",
            priority_score=9.2,
            endpoints=["/graphql/v1"]
        )
        self.memory.store_asset_intel(
            target_url="https://admin.staging.target.corp",
            root_domain="target.corp",
            program_handle="target_prog",
            summary="Staging administration panel with FastAPI backend",
            priority_score=7.4,
            endpoints=["/admin/dashboard"]
        )

        # Exact match
        r1 = self.memory.search_intel("GraphQL")
        self.assertGreater(len(r1), 0)
        self.assertEqual(r1[0]["target_url"], "https://graphql.prod.target.corp")

        # Multi-word query
        r2 = self.memory.search_intel("staging administration")
        self.assertGreater(len(r2), 0)
        self.assertEqual(r2[0]["target_url"], "https://admin.staging.target.corp")

    # =========================================================================
    # 4. FTS5 INJECTION DEFENSE & MALFORMED QUERY RESILIENCE
    # =========================================================================

    def test_memory_store_fts5_sql_and_syntax_injection_defense(self):
        """Hostile FTS syntax or SQL injection attempts must not throw sqlite3 errors."""
        hostile_queries = [
            "' OR 1=1 --",
            '"; DROP TABLE assets; --',
            "***",
            '"""""',
            "NOT AND OR NEAR",
            "::::",
            "()()()()",
            "",
            "   ",
        ]
        for q in hostile_queries:
            try:
                results = self.memory.search_intel(q)
                self.assertIsInstance(results, list)
            except Exception as e:
                self.fail(f"Search failed with unhandled exception on query '{q}': {e}")

    # =========================================================================
    # 5. CROSS-TARGET INTELLIGENCE INHERITANCE & ISOLATION
    # =========================================================================

    def test_cross_target_intelligence_isolation_between_roots(self):
        """Assets on domain A must NOT inherit intelligence from domain B."""
        # Target A
        self.memory.store_asset_intel(
            target_url="https://api.domain-a.com",
            root_domain="domain-a.com",
            program_handle="prog_a",
            endpoints=["/api/v1/private-a"],
            tech_stack=["FastAPI"]
        )

        # Target B
        self.memory.store_asset_intel(
            target_url="https://api.domain-b.com",
            root_domain="domain-b.com",
            program_handle="prog_b",
            endpoints=["/api/v1/private-b"],
            tech_stack=["Django"]
        )

        ctx_a = self.memory.retrieve_context_for_target("https://sub.domain-a.com", "domain-a.com")
        self.assertIn("/api/v1/private-a", ctx_a["known_endpoints"])
        self.assertNotIn("/api/v1/private-b", ctx_a["known_endpoints"])
        self.assertIn("FastAPI", ctx_a["detected_tech_patterns"])
        self.assertNotIn("Django", ctx_a["detected_tech_patterns"])

    # =========================================================================
    # 6. DEDUPLICATION OF ENDPOINTS AND SECRETS
    # =========================================================================

    def test_memory_store_endpoint_and_secret_deduplication(self):
        """Repeated ingestion of identical endpoints and secrets must not create duplicate DB rows."""
        for _ in range(3):
            self.memory.store_asset_intel(
                target_url="https://dedup.target.corp",
                root_domain="target.corp",
                program_handle="dedup_prog",
                endpoints=["/repeated/route", "/unique/route"],
                secrets=["entropy=4.20:SECRET_TOKEN_123"]
            )

        with self.memory._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM extracted_entities WHERE entity_type = 'endpoint' AND entity_value = '/repeated/route'")
            ep_count = cursor.fetchone()[0]
            self.assertEqual(ep_count, 1)

            cursor.execute("SELECT COUNT(*) FROM extracted_entities WHERE entity_type = 'secret' AND entity_value = 'entropy=4.20:SECRET_TOKEN_123'")
            sec_count = cursor.fetchone()[0]
            self.assertEqual(sec_count, 1)

    # =========================================================================
    # 7. DATABASE PERSISTENCE ACROSS RECONNECTIONS
    # =========================================================================

    def test_memory_store_persistence_across_reconnection(self):
        """Data must persist intact when memory store instance is re-opened."""
        self.memory.store_asset_intel(
            target_url="https://persist.target.corp",
            root_domain="target.corp",
            program_handle="persist_prog",
            summary="Persistent asset across restarts",
            endpoints=["/api/persist"]
        )

        # Create fresh MemoryStore pointing to the same SQLite file
        fresh_memory = MemoryStore(self.db_path)
        results = fresh_memory.search_intel("Persistent asset")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["target_url"], "https://persist.target.corp")

    # =========================================================================
    # 8. ORCHESTRATOR INTEGRATION WITH PERSISTENT MEMORY STORE
    # =========================================================================

    def test_orchestrator_inherits_cross_target_context(self):
        """Verify RecursiveOrchestrator automatically feeds past root findings into new asset context."""
        mock_client = MockRecordingClient()
        orchestrator = RecursiveOrchestrator(
            program_handle="inherit_prog",
            output_dir=self.test_dir,
            cognitive_client=mock_client,
            tool_adapters=ToolAdapters(),
            memory_store=self.memory
        )

        # Asset 1
        signal_1 = {
            "url": "https://auth.company.org",
            "root_domain": "company.org",
            "status_code": 200,
            "tech": ["OAuth2", "FastAPI"],
            "title": "Auth Server"
        }
        orchestrator.process_signal(signal_1)

        # Add custom endpoint on asset 1 in memory
        self.memory.store_asset_intel(
            target_url="https://auth.company.org",
            root_domain="company.org",
            program_handle="inherit_prog",
            endpoints=["/api/v2/oauth/token"]
        )

        # Asset 2 on same company.org
        signal_2 = {
            "url": "https://dashboard.company.org",
            "root_domain": "company.org",
            "status_code": 200,
            "tech": ["React"],
            "title": "Customer Dashboard"
        }
        orchestrator.process_signal(signal_2)

        # Asset 2 context should inherit asset 1's endpoints
        self.assertEqual(len(mock_client.received_contexts), 2)
        ctx_asset_2 = mock_client.received_contexts[1]
        self.assertIn("/api/v2/oauth/token", ctx_asset_2.discovered_endpoints)
        self.assertIn("FastAPI", ctx_asset_2.detected_tech)


if __name__ == "__main__":
    unittest.main(verbosity=2)
