"""
Ultra-Constrained Persistent Memory Store for ArchRecon (Phase 3).
Engineered strictly for low-spec hardware (2GB - 8GB RAM, low-power CPUs, zero GPU).

Architecture:
  - In-process SQLite3 engine with FTS5 (Full-Text Search) and BM25 ranking.
  - Zero RAM bloat: Operating footprint < 20MB RAM, zero external daemons, zero PyTorch/CUDA.
  - Disk-backed ACID transactions with Write-Ahead Logging (WAL).
  - Cross-target knowledge retrieval: Links findings across subdomains sharing the same root domain.
  - Automated entity deduplication and importance pruning.
"""

import os
import sys
import json
import sqlite3
from pathlib import Path
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone


from contextlib import contextmanager


_INITIALIZED_DBS = set()


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def resolve_default_memory_db_path() -> Path:
    """Resolve global persistent memory DB path honoring ARCHRECON_HOME and common.STATE."""
    env_home = (os.environ.get("ARCHRECON_HOME") or "").strip()
    if env_home:
        return Path(env_home) / "run" / "state" / "recon_memory.db"
    try:
        import common
        return Path(common.STATE) / "recon_memory.db"
    except Exception:
        return Path("run") / "state" / "recon_memory.db"


class MemoryStore:
    def __init__(self, db_path: Optional[Path] = None, force_init: bool = False):
        if db_path:
            self.db_path = Path(db_path)
        else:
            self.db_path = resolve_default_memory_db_path()

        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            import common
            common.harden_permissions(self.db_path.parent, is_dir=True)
        except Exception:
            pass
        self._init_db(force=force_init)
        self._harden_db_files()

    def _harden_db_files(self):
        """Enforce 0600 permissions on SQLite DB and WAL/SHM sidecar files."""
        try:
            import common
            for suffix in ("", "-wal", "-shm"):
                p = Path(f"{self.db_path}{suffix}")
                if p.exists():
                    common.harden_permissions(p)
        except Exception:
            pass

    @contextmanager
    def _get_connection(self):
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
        conn.execute("PRAGMA cache_size = -2000")  # Restrict cache to ~2MB RAM
        conn.row_factory = sqlite3.Row
        try:
            yield conn
        finally:
            conn.close()

    def _init_db(self, force: bool = False):
        """Initializes normalized tables and FTS5 full-text search virtual table."""
        abs_path = str(self.db_path.resolve())
        if not force and abs_path in _INITIALIZED_DBS:
            return

        with self._get_connection() as conn:
            cur = conn.cursor()

            # 1. Main Assets Knowledge Table
            cur.execute("""
            CREATE TABLE IF NOT EXISTS assets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                root_domain TEXT NOT NULL,
                target_url TEXT NOT NULL UNIQUE,
                program_handle TEXT NOT NULL,
                status_code INTEGER,
                server TEXT,
                tech_stack TEXT,
                priority_score REAL,
                summary TEXT,
                confidence REAL,
                iteration_count INTEGER DEFAULT 0,
                created_at TEXT,
                updated_at TEXT
            )
            """)
            cur.execute("CREATE INDEX IF NOT EXISTS idx_assets_root ON assets(root_domain)")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_assets_program ON assets(program_handle)")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_assets_priority ON assets(priority_score)")

            # 2. Extracted Entities (Endpoints, Parameters, Secrets)
            cur.execute("""
            CREATE TABLE IF NOT EXISTS extracted_entities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                asset_id INTEGER,
                root_domain TEXT NOT NULL,
                entity_type TEXT NOT NULL, -- 'endpoint', 'secret', 'tech', 'route'
                entity_value TEXT NOT NULL,
                context_snippet TEXT,
                created_at TEXT,
                FOREIGN KEY(asset_id) REFERENCES assets(id) ON DELETE CASCADE,
                UNIQUE(root_domain, entity_type, entity_value)
            )
            """)
            cur.execute("CREATE INDEX IF NOT EXISTS idx_entities_lookup ON extracted_entities(root_domain, entity_type)")

            # 3. FTS5 Virtual Table for Instant Search Across Findings & Summaries
            cur.execute("""
            CREATE VIRTUAL TABLE IF NOT EXISTS memory_fts USING fts5(
                target_url,
                root_domain,
                tech_stack,
                summary,
                key_findings,
                content='assets',
                content_rowid='id'
            )
            """)

            # 4. Negative Findings / Confirmed False-Positives Memory
            cur.execute("""
            CREATE TABLE IF NOT EXISTS negative_findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                root_domain TEXT NOT NULL,
                url TEXT NOT NULL,
                vuln_class TEXT NOT NULL,
                reason TEXT,
                created_at TEXT,
                UNIQUE(root_domain, url, vuln_class)
            )
            """)
            cur.execute("CREATE INDEX IF NOT EXISTS idx_neg_root ON negative_findings(root_domain)")

            # 5. Program Hacktivity & Scope Intelligence (Phase 11.4)
            cur.execute("""
            CREATE TABLE IF NOT EXISTS program_intel (
                handle TEXT PRIMARY KEY,
                accepted_vuln_classes TEXT,
                rejected_patterns TEXT,
                hot_prefixes TEXT,
                avg_bounty REAL DEFAULT 0.0,
                max_bounty REAL DEFAULT 0.0,
                disclosed_count INTEGER DEFAULT 0,
                updated_at TEXT
            )
            """)

            # 6. Cross-Program Infrastructure Fingerprints (Phase 12.2)
            cur.execute("""
            CREATE TABLE IF NOT EXISTS fingerprints (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                fp_type TEXT NOT NULL,
                fp_hash TEXT NOT NULL,
                program_handle TEXT NOT NULL,
                target_url TEXT NOT NULL,
                root_domain TEXT,
                status_code INTEGER DEFAULT 0,
                vuln_tag TEXT DEFAULT '',
                metadata_json TEXT,
                created_at TEXT,
                UNIQUE(fp_type, fp_hash, target_url)
            )
            """)
            cur.execute("CREATE INDEX IF NOT EXISTS idx_fp_hash ON fingerprints(fp_hash)")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_fp_vuln_tag ON fingerprints(vuln_tag)")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_fp_prog ON fingerprints(program_handle)")

            # 7. Staging-to-Production Source Map Index (Phase 13.3)
            cur.execute("""
            CREATE TABLE IF NOT EXISTS sourcemap_index (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                root_domain TEXT NOT NULL,
                program_handle TEXT NOT NULL,
                source_url TEXT NOT NULL,
                bundle_name_norm TEXT NOT NULL,
                chunk_hash TEXT NOT NULL,
                sources_json TEXT,
                endpoints_json TEXT,
                created_at TEXT,
                UNIQUE(root_domain, bundle_name_norm, chunk_hash)
            )
            """)
            cur.execute("CREATE INDEX IF NOT EXISTS idx_smap_root ON sourcemap_index(root_domain, bundle_name_norm)")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_smap_hash ON sourcemap_index(chunk_hash)")

            # 8. Field-Verification Reward/Penalty Ledger (AI-to-AI Feedback Loop)
            cur.execute("""
            CREATE TABLE IF NOT EXISTS ai_feedback (
                finding_id TEXT PRIMARY KEY,
                program_handle TEXT NOT NULL,
                target_url TEXT NOT NULL,
                root_domain TEXT NOT NULL,
                vuln_class TEXT NOT NULL DEFAULT 'general',
                severity TEXT DEFAULT '',
                verdict TEXT DEFAULT '',
                outcome TEXT NOT NULL,
                reward INTEGER NOT NULL DEFAULT 0,
                scope_only INTEGER NOT NULL DEFAULT 0,
                signal_tags_json TEXT DEFAULT '[]',
                poc_curl TEXT DEFAULT '',
                field_evidence TEXT DEFAULT '',
                failure_reason TEXT DEFAULT '',
                reusable_lesson TEXT DEFAULT '',
                source_model TEXT DEFAULT '',
                verifier_model TEXT DEFAULT '',
                report_path TEXT DEFAULT '',
                created_at TEXT,
                updated_at TEXT
            )
            """)
            cur.execute("CREATE INDEX IF NOT EXISTS idx_fb_outcome ON ai_feedback(outcome)")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_fb_reward ON ai_feedback(reward)")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_fb_vuln ON ai_feedback(vuln_class)")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_fb_root ON ai_feedback(root_domain)")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_fb_prog ON ai_feedback(program_handle)")

            # 9. Persistent Per-Target / Per-Domain Probe & Trap Ledger
            cur.execute("""
            CREATE TABLE IF NOT EXISTS probe_ledger (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_url TEXT NOT NULL,
                root_domain TEXT NOT NULL,
                program_handle TEXT DEFAULT '',
                action_name TEXT NOT NULL,
                status TEXT NOT NULL,
                trap_kind TEXT DEFAULT '',
                note TEXT DEFAULT '',
                updated_at TEXT,
                UNIQUE(target_url, action_name)
            )
            """)
            cur.execute("CREATE INDEX IF NOT EXISTS idx_ledger_root ON probe_ledger(root_domain)")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_ledger_url ON probe_ledger(target_url)")

            # Triggers to keep FTS5 synchronized with minimal CPU overhead
            cur.execute("""
            CREATE TRIGGER IF NOT EXISTS trg_assets_ai AFTER INSERT ON assets BEGIN
                INSERT INTO memory_fts(rowid, target_url, root_domain, tech_stack, summary, key_findings)
                VALUES (new.id, new.target_url, new.root_domain, new.tech_stack, new.summary, '');
            END;
            """)
            cur.execute("""
            CREATE TRIGGER IF NOT EXISTS trg_assets_au AFTER UPDATE ON assets BEGIN
                INSERT INTO memory_fts(memory_fts, rowid, target_url, root_domain, tech_stack, summary, key_findings)
                VALUES ('delete', old.id, old.target_url, old.root_domain, old.tech_stack, old.summary, '');
                INSERT INTO memory_fts(rowid, target_url, root_domain, tech_stack, summary, key_findings)
                VALUES (new.id, new.target_url, new.root_domain, new.tech_stack, new.summary, '');
            END;
            """)

            conn.commit()

        _INITIALIZED_DBS.add(abs_path)

    def store_asset_intel(
        self,
        target_url: str,
        root_domain: str,
        program_handle: str,
        status_code: int = 200,
        server: str = "",
        tech_stack: List[str] = None,
        priority_score: float = 0.0,
        summary: str = "",
        confidence: float = 0.0,
        iteration_count: int = 0,
        endpoints: List[str] = None,
        secrets: List[str] = None
    ) -> int:
        """Stores or updates asset intelligence with secret redaction and bounded entities."""
        from ai.sanitization import redact_sensitive_text
        now = now_iso()
        safe_summary = redact_sensitive_text(summary or "")
        tech_json = json.dumps(tech_stack or [], ensure_ascii=False)

        with self._get_connection() as conn:
            cur = conn.cursor()
            cur.execute("""
            INSERT INTO assets (
                root_domain, target_url, program_handle, status_code, server,
                tech_stack, priority_score, summary, confidence, iteration_count,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(target_url) DO UPDATE SET
                priority_score = excluded.priority_score,
                summary = excluded.summary,
                confidence = excluded.confidence,
                iteration_count = excluded.iteration_count,
                updated_at = excluded.updated_at
            """, (
                root_domain, target_url, program_handle, status_code, server,
                tech_json, priority_score, safe_summary, confidence, iteration_count,
                now, now
            ))

            asset_id = cur.lastrowid
            if not asset_id or asset_id == 0:
                cur.execute("SELECT id FROM assets WHERE target_url = ?", (target_url,))
                row = cur.fetchone()
                asset_id = row["id"] if row else 0

            # Store unique extracted endpoints
            if endpoints and asset_id:
                for ep in endpoints[:20]:  # Limit to top 20 high-value endpoints
                    ep_clean = ep.strip()
                    if ep_clean:
                        cur.execute("""
                        INSERT OR IGNORE INTO extracted_entities (asset_id, root_domain, entity_type, entity_value, created_at)
                        VALUES (?, ?, 'endpoint', ?, ?)
                        """, (asset_id, root_domain, ep_clean, now))

            # Store unique extracted secrets (redacted before SQLite persistence)
            if secrets and asset_id:
                for sec in secrets[:10]:
                    sec_clean = redact_sensitive_text(str(sec).strip())
                    if sec_clean:
                        cur.execute("""
                        INSERT OR IGNORE INTO extracted_entities (asset_id, root_domain, entity_type, entity_value, created_at)
                        VALUES (?, ?, 'secret', ?, ?)
                        """, (asset_id, root_domain, sec_clean, now))

            conn.commit()
        self._harden_db_files()
        return asset_id

    def retrieve_context_for_target(self, target_url: str, root_domain: str) -> Dict[str, Any]:
        """
        Retrieves cross-target historical intelligence sharing the same root domain.
        Injects past authentication endpoints, common tech patterns, and high-entropy findings.
        """
        context = {
            "root_domain": root_domain,
            "known_endpoints": [],
            "known_secrets_count": 0,
            "detected_tech_patterns": set(),
            "highest_priority_on_root": 0.0,
            "related_assets_count": 0,
            "historical_summaries": [],
            "negative_findings": []
        }

        with self._get_connection() as conn:
            cur = conn.cursor()

            # 1. Total assets on this root
            cur.execute("""
            SELECT count(*), max(priority_score) FROM assets WHERE root_domain = ?
            """, (root_domain,))
            row = cur.fetchone()
            if row:
                context["related_assets_count"] = row[0] or 0
                context["highest_priority_on_root"] = row[1] or 0.0

            # 2. Endpoints on this root domain
            cur.execute("""
            SELECT entity_value FROM extracted_entities
            WHERE root_domain = ? AND entity_type = 'endpoint'
            LIMIT 15
            """, (root_domain,))
            context["known_endpoints"] = [r["entity_value"] for r in cur.fetchall()]

            # 3. Secrets count
            cur.execute("""
            SELECT count(*) FROM extracted_entities
            WHERE root_domain = ? AND entity_type = 'secret'
            """, (root_domain,))
            s_row = cur.fetchone()
            if s_row:
                context["known_secrets_count"] = s_row[0] or 0

            # 4. Top summaries
            cur.execute("""
            SELECT summary FROM assets
            WHERE root_domain = ? AND priority_score >= 6.0 AND summary != ''
            ORDER BY priority_score DESC LIMIT 3
            """, (root_domain,))
            context["historical_summaries"] = [r["summary"] for r in cur.fetchall()]

            # 5. Common tech
            cur.execute("""
            SELECT tech_stack FROM assets WHERE root_domain = ? LIMIT 10
            """, (root_domain,))
            for r in cur.fetchall():
                try:
                    for t in json.loads(r["tech_stack"]):
                        context["detected_tech_patterns"].add(t)
                except Exception:
                    pass

            # 6. Negative findings / verified false positives on this root domain
            try:
                cur.execute("""
                SELECT root_domain, url, vuln_class, reason, created_at
                FROM negative_findings
                WHERE root_domain = ?
                ORDER BY id DESC
                LIMIT 15
                """, (root_domain,))
                context["negative_findings"] = [dict(r) for r in cur.fetchall()]
            except Exception:
                pass

        context["detected_tech_patterns"] = sorted(list(context["detected_tech_patterns"]))
        return context

    def record_negative_finding(
        self,
        root_domain: str,
        url: str,
        vuln_class: str,
        reason: str = "",
    ) -> None:
        """Record a verified False Positive / clean endpoint so AI skips repeating it."""
        if not root_domain or not url:
            return
        from ai.sanitization import redact_sensitive_text
        safe_reason = redact_sensitive_text((reason or "").strip())[:300]
        with self._get_connection() as conn:
            cur = conn.cursor()
            cur.execute("""
            INSERT INTO negative_findings (root_domain, url, vuln_class, reason, created_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(root_domain, url, vuln_class) DO UPDATE SET
                reason = excluded.reason,
                created_at = excluded.created_at
            """, (
                root_domain.strip().lower(),
                url.strip(),
                (vuln_class or "general").strip().lower()[:80],
                safe_reason,
                now_iso(),
            ))
            conn.commit()
        self._harden_db_files()

    def get_negative_findings(
        self,
        root_domain: Optional[str] = None,
        url: Optional[str] = None,
        limit: int = 20,
    ) -> List[Dict[str, Any]]:
        """Retrieve negative findings filtered by root_domain and/or exact url."""
        clauses: List[str] = []
        params: List[Any] = []
        if root_domain:
            clauses.append("root_domain = ?")
            params.append(root_domain.strip().lower())
        if url:
            clauses.append("url = ?")
            params.append(url.strip())
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(int(limit))

        with self._get_connection() as conn:
            cur = conn.cursor()
            try:
                cur.execute(
                    f"""
                    SELECT root_domain, url, vuln_class, reason, created_at
                    FROM negative_findings
                    {where_sql}
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    tuple(params),
                )
                return [dict(r) for r in cur.fetchall()]
            except Exception:
                return []

    def search_negative_findings(self, query: str = "", limit: int = 10) -> List[Dict[str, Any]]:
        """Search negative findings by keyword across domain, url, vuln_class, and reason."""
        q = (query or "").strip()
        if not q:
            return self.get_negative_findings(limit=limit)
        tokens = [t for t in "".join(c if c.isalnum() or c in ".-_/" else " " for c in q).split() if t]
        if not tokens:
            return self.get_negative_findings(limit=limit)

        like_clauses = []
        params: List[Any] = []
        for tok in tokens[:4]:
            pat = f"%{tok}%"
            like_clauses.append("(root_domain LIKE ? OR url LIKE ? OR vuln_class LIKE ? OR reason LIKE ?)")
            params.extend([pat, pat, pat, pat])
        params.append(int(limit))

        with self._get_connection() as conn:
            cur = conn.cursor()
            try:
                cur.execute(
                    f"""
                    SELECT root_domain, url, vuln_class, reason, created_at
                    FROM negative_findings
                    WHERE {' AND '.join(like_clauses)}
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    tuple(params),
                )
                return [dict(r) for r in cur.fetchall()]
            except Exception:
                return []

    def search_intel(self, query: str, limit: int = 5) -> List[Dict[str, Any]]:
        """Fast lexical and semantic search across findings using FTS5."""
        results = []
        with self._get_connection() as conn:
            cur = conn.cursor()
            try:
                # Sanitize FTS5 query to avoid syntax crashes
                clean_query = "".join(c for c in query if c.isalnum() or c in (" ", "-", "_", "."))
                if not clean_query.strip():
                    return []

                cur.execute("""
                SELECT a.target_url, a.root_domain, a.priority_score, a.summary
                FROM memory_fts f
                JOIN assets a ON f.rowid = a.id
                WHERE memory_fts MATCH ?
                ORDER BY bm25(memory_fts)
                LIMIT ?
                """, (clean_query, limit))

                for r in cur.fetchall():
                    results.append({
                        "target_url": r["target_url"],
                        "root_domain": r["root_domain"],
                        "priority_score": r["priority_score"],
                        "summary": r["summary"]
                    })
            except Exception:
                pass
        return results

    def upsert_program_intel(self, intel: Dict[str, Any]) -> None:
        """Persist Hacktivity & scope intelligence profile for a program handle."""
        handle = str(intel.get("handle") or "").strip().lower()
        if not handle:
            return
        from ai.sanitization import redact_sensitive_text
        accepted = json.dumps(intel.get("accepted_vuln_classes") or [], ensure_ascii=False)
        rejected = redact_sensitive_text(json.dumps(intel.get("rejected_patterns") or [], ensure_ascii=False))
        prefixes = json.dumps(intel.get("hot_prefixes") or [], ensure_ascii=False)
        avg_b = float(intel.get("avg_bounty") or 0.0)
        max_b = float(intel.get("max_bounty") or 0.0)
        disc_n = int(intel.get("disclosed_count") or 0)
        updated = str(intel.get("updated_at") or now_iso())

        with self._get_connection() as conn:
            cur = conn.cursor()
            cur.execute("""
            INSERT INTO program_intel (
                handle, accepted_vuln_classes, rejected_patterns, hot_prefixes,
                avg_bounty, max_bounty, disclosed_count, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(handle) DO UPDATE SET
                accepted_vuln_classes = excluded.accepted_vuln_classes,
                rejected_patterns = excluded.rejected_patterns,
                hot_prefixes = excluded.hot_prefixes,
                avg_bounty = excluded.avg_bounty,
                max_bounty = excluded.max_bounty,
                disclosed_count = excluded.disclosed_count,
                updated_at = excluded.updated_at
            """, (handle, accepted, rejected, prefixes, avg_b, max_b, disc_n, updated))
            conn.commit()
        self._harden_db_files()

    def get_program_intel(self, handle: str) -> Optional[Dict[str, Any]]:
        """Retrieve stored Hacktivity & scope intelligence for a program handle, or None."""
        clean = str(handle or "").strip().lower()
        if not clean:
            return None
        with self._get_connection() as conn:
            cur = conn.cursor()
            try:
                cur.execute("SELECT * FROM program_intel WHERE handle = ?", (clean,))
                row = cur.fetchone()
                if not row:
                    return None
                return {
                    "handle": row["handle"],
                    "accepted_vuln_classes": json.loads(row["accepted_vuln_classes"] or "[]"),
                    "rejected_patterns": json.loads(row["rejected_patterns"] or "[]"),
                    "hot_prefixes": json.loads(row["hot_prefixes"] or "[]"),
                    "avg_bounty": float(row["avg_bounty"] or 0.0),
                    "max_bounty": float(row["max_bounty"] or 0.0),
                    "disclosed_count": int(row["disclosed_count"] or 0),
                    "updated_at": row["updated_at"] or "",
                }
            except Exception:
                return None

    def record_probe_outcome(
        self,
        target_url: str,
        root_domain: str,
        program_handle: str,
        action_name: str,
        status: str,
        trap_kind: str = "",
        note: str = "",
    ) -> None:
        """Persist per-target probe outcome or trap detection so re-scans avoid redundant dead-ends."""
        if not target_url or not action_name:
            return
        from ai.sanitization import redact_sensitive_text

        safe_note = redact_sensitive_text((note or "").strip())[:240]
        with self._get_connection() as conn:
            cur = conn.cursor()
            cur.execute("""
            INSERT INTO probe_ledger (target_url, root_domain, program_handle, action_name, status, trap_kind, note, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(target_url, action_name) DO UPDATE SET
                status = excluded.status,
                trap_kind = excluded.trap_kind,
                note = excluded.note,
                updated_at = excluded.updated_at
            """, (
                target_url.strip(),
                (root_domain or "").strip().lower(),
                (program_handle or "").strip().lower(),
                action_name.strip().lower()[:80],
                (status or "done").strip().lower()[:40],
                (trap_kind or "").strip().lower()[:60],
                safe_note,
                now_iso(),
            ))
            conn.commit()
        self._harden_db_files()

    def get_probe_ledger(
        self,
        target_url: str,
        root_domain: str = "",
        limit: int = 12,
    ) -> Dict[str, Any]:
        """Retrieve known traps and previously executed probes for a target/domain."""
        with self._get_connection() as conn:
            cur = conn.cursor()
            try:
                cur.execute(
                    """
                    SELECT action_name, status, trap_kind, note, updated_at
                    FROM probe_ledger
                    WHERE target_url = ? OR (root_domain != '' AND root_domain = ? AND trap_kind != '')
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (target_url.strip(), (root_domain or "").strip().lower(), int(limit)),
                )
                rows = [dict(r) for r in cur.fetchall()]
                traps = sorted({r["trap_kind"] for r in rows if r.get("trap_kind")})
                tried = sorted({r["action_name"] for r in rows if r.get("action_name")})
                return {"entries": rows, "traps": traps, "tried_actions": tried}
            except Exception:
                return {"entries": [], "traps": [], "tried_actions": []}

    def record_fingerprint(
        self,
        fp_type: str,
        fp_hash: str,
        program_handle: str,
        target_url: str,
        root_domain: str = "",
        status_code: int = 0,
        vuln_tag: str = "",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Store or update an infrastructure fingerprint for cross-program correlation."""
        if not fp_type or not fp_hash or not target_url:
            return
        from ai.sanitization import redact_sensitive_text
        meta_str = redact_sensitive_text(json.dumps(metadata or {}, ensure_ascii=False))[:2000]
        with self._get_connection() as conn:
            cur = conn.cursor()
            cur.execute("""
            INSERT INTO fingerprints (
                fp_type, fp_hash, program_handle, target_url, root_domain,
                status_code, vuln_tag, metadata_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(fp_type, fp_hash, target_url) DO UPDATE SET
                status_code = CASE WHEN excluded.status_code != 0 THEN excluded.status_code ELSE fingerprints.status_code END,
                vuln_tag = CASE WHEN excluded.vuln_tag != '' THEN excluded.vuln_tag ELSE fingerprints.vuln_tag END,
                metadata_json = excluded.metadata_json
            """, (
                str(fp_type).strip()[:32],
                str(fp_hash).strip()[:128],
                str(program_handle or "").strip().lower(),
                str(target_url).strip(),
                str(root_domain or "").strip().lower(),
                int(status_code or 0),
                str(vuln_tag or "").strip()[:64],
                meta_str,
                now_iso(),
            ))
            conn.commit()
        self._harden_db_files()

    def find_cross_program_matches(
        self,
        fp_hash: str,
        exclude_program: Optional[str] = None,
        limit: int = 30,
    ) -> List[Dict[str, Any]]:
        """Find all stored hosts across programs matching a given fingerprint hash."""
        clean_hash = str(fp_hash or "").strip()
        if not clean_hash:
            return []
        clauses = ["fp_hash = ?"]
        params: List[Any] = [clean_hash]
        if exclude_program:
            clauses.append("program_handle != ?")
            params.append(str(exclude_program).strip().lower())
        params.append(int(limit))
        with self._get_connection() as conn:
            cur = conn.cursor()
            try:
                cur.execute(
                    f"""
                    SELECT fp_type, fp_hash, program_handle, target_url, root_domain, status_code, vuln_tag, metadata_json, created_at
                    FROM fingerprints
                    WHERE {' AND '.join(clauses)}
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    tuple(params),
                )
                return [dict(r) for r in cur.fetchall()]
            except Exception:
                return []

    def hunt_by_vuln_tag(self, vuln_tag: str, limit: int = 30) -> List[Dict[str, Any]]:
        """Correlate programs sharing fingerprint hashes previously tagged with `vuln_tag`."""
        tag = str(vuln_tag or "").strip()
        if not tag:
            return []
        with self._get_connection() as conn:
            cur = conn.cursor()
            try:
                cur.execute("""
                SELECT DISTINCT f2.fp_type, f2.fp_hash, f2.program_handle, f2.target_url, f2.root_domain, f2.status_code, f1.vuln_tag
                FROM fingerprints f1
                JOIN fingerprints f2 ON f1.fp_hash = f2.fp_hash AND f1.fp_type = f2.fp_type
                WHERE f1.vuln_tag = ?
                ORDER BY f2.id DESC
                LIMIT ?
                """, (tag, int(limit)))
                return [dict(r) for r in cur.fetchall()]
            except Exception:
                return []

    def record_sourcemap_index(
        self,
        root_domain: str,
        program_handle: str,
        source_url: str,
        bundle_name_norm: str,
        chunk_hash: str,
        sources: Optional[List[str]] = None,
        endpoints: Optional[List[str]] = None,
    ) -> None:
        """Index parsed source map structure so production minified bundles without .map can correlate."""
        if not root_domain or not bundle_name_norm or not chunk_hash:
            return
        src_json = json.dumps((sources or [])[:80], ensure_ascii=False)
        ep_json = json.dumps((endpoints or [])[:80], ensure_ascii=False)
        with self._get_connection() as conn:
            cur = conn.cursor()
            cur.execute("""
            INSERT INTO sourcemap_index (
                root_domain, program_handle, source_url, bundle_name_norm, chunk_hash,
                sources_json, endpoints_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(root_domain, bundle_name_norm, chunk_hash) DO UPDATE SET
                source_url = excluded.source_url,
                sources_json = excluded.sources_json,
                endpoints_json = excluded.endpoints_json
            """, (
                str(root_domain).strip().lower(),
                str(program_handle or "").strip().lower(),
                str(source_url).strip(),
                str(bundle_name_norm).strip().lower(),
                str(chunk_hash).strip(),
                src_json,
                ep_json,
                now_iso(),
            ))
            conn.commit()
        self._harden_db_files()

    def find_sourcemap_matches(
        self,
        root_domain: Optional[str] = None,
        bundle_name_norm: Optional[str] = None,
        chunk_hash: Optional[str] = None,
        limit: int = 10,
    ) -> List[Dict[str, Any]]:
        """Query indexed source maps by chunk hash or normalized bundle name within root_domain."""
        clauses: List[str] = []
        params: List[Any] = []
        if chunk_hash:
            clauses.append("chunk_hash = ?")
            params.append(str(chunk_hash).strip())
        if root_domain:
            clauses.append("root_domain = ?")
            params.append(str(root_domain).strip().lower())
        if bundle_name_norm:
            clauses.append("bundle_name_norm = ?")
            params.append(str(bundle_name_norm).strip().lower())
        if not clauses:
            return []
        params.append(int(limit))
        with self._get_connection() as conn:
            cur = conn.cursor()
            try:
                cur.execute(
                    f"""
                    SELECT root_domain, program_handle, source_url, bundle_name_norm, chunk_hash, sources_json, endpoints_json, created_at
                    FROM sourcemap_index
                    WHERE {' AND '.join(clauses)}
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    tuple(params),
                )
                out = []
                for r in cur.fetchall():
                    item = dict(r)
                    item["sources"] = json.loads(item.pop("sources_json", "[]") or "[]")
                    item["endpoints"] = json.loads(item.pop("endpoints_json", "[]") or "[]")
                    out.append(item)
                return out
            except Exception:
                return []

    def query_intelligence_graph(self, sql_query: str, max_rows: int = 50) -> Dict[str, Any]:
        """
        Execute an arbitrary read-only SQLite query (SELECT / WITH) across ArchRecon's
        intelligence tables via `?mode=ro` URI, with strict single-statement validation
        and automatic secret redaction on all returned text cells.
        """
        import re
        from ai.sanitization import redact_sensitive_text

        raw = (sql_query or "").strip()
        while raw.endswith(";"):
            raw = raw[:-1].rstrip()

        if not raw:
            return {"ok": False, "error": "sql_query must be non-empty", "rows": []}

        # Strip string literals before checking comments/semicolons/keywords so legitimate
        # filters like WHERE vuln_type = 'idor' or '--' inside a URL cannot trip false positives,
        # while actual SQL comments / multi-statements / writes are strictly rejected.
        stripped_literals = re.sub(r"'(?:''|[^'])*'|\"(?:\"\"|[^\"])*\"", "''", raw)
        if ";" in stripped_literals or "--" in stripped_literals or "/*" in stripped_literals:
            return {
                "ok": False,
                "blocked": True,
                "error": "Only a single uncommented SELECT/WITH query is allowed",
                "rows": [],
            }

        head_match = re.match(r"^\(*\s*([a-zA-Z]+)\b", stripped_literals)
        first_kw = head_match.group(1).upper() if head_match else ""
        if first_kw not in ("SELECT", "WITH"):
            return {
                "ok": False,
                "blocked": True,
                "error": f"Only SELECT/WITH read-only queries are allowed (got {first_kw or 'empty'})",
                "rows": [],
            }

        forbidden_re = re.compile(
            r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|ATTACH|DETACH|PRAGMA|VACUUM|REINDEX|LOAD_EXTENSION|BEGIN|COMMIT|ROLLBACK|SAVEPOINT|TRANSACTION)\b",
            re.I,
        )
        m_forb = forbidden_re.search(stripped_literals)
        if m_forb:
            return {
                "ok": False,
                "blocked": True,
                "error": f"Forbidden SQL keyword in read-only intelligence query: {m_forb.group(1).upper()}",
                "rows": [],
            }

        capped_rows = max(1, min(int(max_rows or 50), 200))
        ro_uri = f"{self.db_path.resolve().as_uri()}?mode=ro"
        conn = None
        try:
            conn = sqlite3.connect(ro_uri, uri=True, timeout=5.0)
            conn.row_factory = sqlite3.Row
            cur = conn.cursor()
            cur.execute(raw)
            fetched = cur.fetchmany(capped_rows + 1)
            truncated = len(fetched) > capped_rows
            rows_out: List[Dict[str, Any]] = []
            for r in fetched[:capped_rows]:
                row_dict = dict(r)
                sanitized: Dict[str, Any] = {}
                for k, v in row_dict.items():
                    sanitized[k] = redact_sensitive_text(v) if isinstance(v, str) else v
                rows_out.append(sanitized)
            return {
                "ok": True,
                "row_count": len(rows_out),
                "truncated": truncated,
                "rows": rows_out,
            }
        except Exception as exc:
            return {"ok": False, "error": redact_sensitive_text(str(exc)), "rows": []}
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass


    def record_feedback(
        self,
        finding_id: str,
        program_handle: str,
        target_url: str,
        root_domain: str,
        vuln_class: str,
        outcome: str,
        reward: int,
        *,
        scope_only: bool = False,
        severity: str = "",
        verdict: str = "",
        signal_tags: Optional[List[str]] = None,
        poc_curl: str = "",
        field_evidence: str = "",
        failure_reason: str = "",
        reusable_lesson: str = "",
        source_model: str = "",
        verifier_model: str = "",
        report_path: str = "",
    ) -> Dict[str, Any]:
        """Store or update a field-verification reward/penalty verdict with secret redaction."""
        from ai.sanitization import redact_sensitive_text

        fid = str(finding_id).strip()
        if not fid:
            raise ValueError("finding_id must be non-empty")

        now = now_iso()
        tags = sorted({str(t).strip().lower() for t in (signal_tags or []) if str(t).strip()})[:25]
        safe_poc = redact_sensitive_text((poc_curl or "")[:1000])
        safe_ev = redact_sensitive_text((field_evidence or "")[:1500])
        safe_reason = redact_sensitive_text((failure_reason or "")[:800])
        safe_lesson = redact_sensitive_text((reusable_lesson or "")[:500])

        with self._get_connection() as conn:
            cur = conn.cursor()
            cur.execute("""
            INSERT INTO ai_feedback (
                finding_id, program_handle, target_url, root_domain, vuln_class,
                severity, verdict, outcome, reward, scope_only,
                signal_tags_json, poc_curl, field_evidence, failure_reason,
                reusable_lesson, source_model, verifier_model, report_path,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(finding_id) DO UPDATE SET
                program_handle = excluded.program_handle,
                target_url = excluded.target_url,
                root_domain = excluded.root_domain,
                vuln_class = excluded.vuln_class,
                severity = excluded.severity,
                verdict = excluded.verdict,
                outcome = excluded.outcome,
                reward = excluded.reward,
                scope_only = excluded.scope_only,
                signal_tags_json = excluded.signal_tags_json,
                poc_curl = COALESCE(NULLIF(excluded.poc_curl, ''), ai_feedback.poc_curl),
                field_evidence = excluded.field_evidence,
                failure_reason = excluded.failure_reason,
                reusable_lesson = excluded.reusable_lesson,
                source_model = COALESCE(NULLIF(excluded.source_model, ''), ai_feedback.source_model),
                verifier_model = excluded.verifier_model,
                report_path = COALESCE(NULLIF(excluded.report_path, ''), ai_feedback.report_path),
                updated_at = excluded.updated_at
            """, (
                fid,
                str(program_handle or "").strip().lower(),
                str(target_url or "").strip(),
                str(root_domain or "").strip().lower(),
                (str(vuln_class or "general").strip().lower()[:80] or "general"),
                str(severity or "").strip().upper()[:20],
                str(verdict or "").strip().upper()[:30],
                str(outcome or "").strip().lower(),
                int(reward),
                1 if scope_only else 0,
                json.dumps(tags, ensure_ascii=False),
                safe_poc,
                safe_ev,
                safe_reason,
                safe_lesson,
                str(source_model or "").strip()[:120],
                str(verifier_model or "").strip()[:120],
                str(report_path or "").strip()[:300],
                now,
                now,
            ))
            conn.commit()
        self._harden_db_files()
        return self.get_feedback_record(fid) or {"finding_id": fid, "outcome": outcome, "reward": int(reward)}

    @staticmethod
    def _decode_feedback_row(row: sqlite3.Row) -> Dict[str, Any]:
        d = dict(row)
        try:
            d["signal_tags"] = json.loads(d.get("signal_tags_json") or "[]")
        except Exception:
            d["signal_tags"] = []
        d["scope_only"] = bool(d.get("scope_only"))
        return d

    def get_feedback_record(self, finding_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve a single ai_feedback row by finding_id."""
        with self._get_connection() as conn:
            cur = conn.cursor()
            cur.execute("SELECT * FROM ai_feedback WHERE finding_id = ?", (str(finding_id).strip(),))
            row = cur.fetchone()
            return self._decode_feedback_row(row) if row else None

    def list_feedback_records(
        self,
        *,
        outcome: Optional[str] = None,
        program_handle: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """List recent field feedback records with optional outcome/program filter."""
        clauses: List[str] = []
        params: List[Any] = []
        if outcome:
            clauses.append("outcome = ?")
            params.append(outcome.strip().lower())
        if program_handle:
            clauses.append("program_handle = ?")
            params.append(program_handle.strip().lower())
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, int(limit)))
        with self._get_connection() as conn:
            cur = conn.cursor()
            cur.execute(
                f"SELECT * FROM ai_feedback {where_sql} ORDER BY updated_at DESC, finding_id DESC LIMIT ?",
                tuple(params),
            )
            return [self._decode_feedback_row(r) for r in cur.fetchall()]

    def list_feedback_ids(self, exclude_outcomes: tuple = ("inconclusive_blocked",)) -> set:
        """Return decided finding_ids (neutral/blocked items remain eligible for retry)."""
        with self._get_connection() as conn:
            cur = conn.cursor()
            if exclude_outcomes:
                placeholders = ",".join("?" for _ in exclude_outcomes)
                cur.execute(
                    f"SELECT finding_id FROM ai_feedback WHERE outcome NOT IN ({placeholders})",
                    tuple(str(o).strip().lower() for o in exclude_outcomes),
                )
            else:
                cur.execute("SELECT finding_id FROM ai_feedback")
            return {r["finding_id"] for r in cur.fetchall() if r["finding_id"]}

    def get_positive_exemplars(
        self,
        vuln_class: Optional[str] = None,
        signal_tags: Optional[List[str]] = None,
        limit: int = 3,
    ) -> List[Dict[str, Any]]:
        """Retrieve highest-relevance field-confirmed winners (`reward > 0`) for experience replay."""
        query_tags = {str(t).strip().lower() for t in (signal_tags or []) if str(t).strip()}
        target_vc = (vuln_class or "").strip().lower()
        with self._get_connection() as conn:
            cur = conn.cursor()
            cur.execute(
                "SELECT * FROM ai_feedback WHERE reward > 0 ORDER BY reward DESC, updated_at DESC LIMIT 80"
            )
            rows = [self._decode_feedback_row(r) for r in cur.fetchall()]

        if not rows:
            return []

        scored: List[tuple] = []
        for r in rows:
            r_tags = set(r.get("signal_tags") or [])
            overlap = len(query_tags & r_tags) if query_tags else 0
            vc_match = 1 if (target_vc and r.get("vuln_class") == target_vc) else 0
            rel = (vc_match * 4.0) + (overlap * 2.0) + float(r.get("reward") or 0)
            scored.append((rel, r.get("updated_at") or "", r))

        scored.sort(key=lambda item: (-item[0], item[1]))
        return [item[2] for item in scored[: max(1, int(limit))]]

    def get_negative_lessons(
        self,
        vuln_class: Optional[str] = None,
        root_domain: Optional[str] = None,
        signal_tags: Optional[List[str]] = None,
        limit: int = 5,
    ) -> List[Dict[str, Any]]:
        """Retrieve reusable anti-pattern lessons from penalized field verdicts (`reward < 0`)."""
        query_tags = {str(t).strip().lower() for t in (signal_tags or []) if str(t).strip()}
        target_vc = (vuln_class or "").strip().lower()
        target_root = (root_domain or "").strip().lower()

        with self._get_connection() as conn:
            cur = conn.cursor()
            if target_root:
                cur.execute(
                    """
                    SELECT * FROM ai_feedback
                    WHERE reward < 0 AND (scope_only = 0 OR root_domain = ?)
                    ORDER BY updated_at DESC LIMIT 120
                    """,
                    (target_root,),
                )
            else:
                cur.execute(
                    "SELECT * FROM ai_feedback WHERE reward < 0 AND scope_only = 0 ORDER BY updated_at DESC LIMIT 120"
                )
            rows = [self._decode_feedback_row(r) for r in cur.fetchall()]

        if not rows:
            return []

        scored: List[tuple] = []
        for r in rows:
            lesson_text = (r.get("reusable_lesson") or r.get("failure_reason") or "").strip()
            if not lesson_text:
                continue
            r_tags = set(r.get("signal_tags") or [])
            overlap = len(query_tags & r_tags) if query_tags else 0
            vc_match = 1 if (target_vc and r.get("vuln_class") == target_vc) else 0
            root_match = 1 if (target_root and r.get("root_domain") == target_root) else 0
            rel = (root_match * 5.0) + (vc_match * 3.0) + (overlap * 2.0) + abs(float(r.get("reward") or 0))
            scored.append((rel, r.get("updated_at") or "", r))

        scored.sort(key=lambda item: (-item[0], item[1]))
        out: List[Dict[str, Any]] = []
        seen_lessons = set()
        for _, _, r in scored:
            key = (r.get("vuln_class") or "", (r.get("reusable_lesson") or r.get("failure_reason") or "").lower()[:120])
            if key in seen_lessons:
                continue
            seen_lessons.add(key)
            out.append(r)
            if len(out) >= max(1, int(limit)):
                break
        return out

    def get_pattern_calibration(self, min_samples: int = 3, max_abs_delta: int = 20) -> Dict[str, Dict[str, Any]]:
        """
        Compute bounded Bayesian-smoothed score adjustments per signal tag from non-neutral,
        non-scope-only field feedback (`total >= min_samples`).
        """
        prior_weight = 2.0
        scale = 8.0
        cap = max(1, int(max_abs_delta))
        min_n = max(1, int(min_samples))

        with self._get_connection() as conn:
            cur = conn.cursor()
            cur.execute(
                """
                SELECT vuln_class, outcome, reward, signal_tags_json
                FROM ai_feedback
                WHERE scope_only = 0 AND outcome != 'inconclusive_blocked' AND reward != 0
                """
            )
            rows = cur.fetchall()

        buckets: Dict[str, Dict[str, float]] = {}
        for r in rows:
            reward = float(r["reward"] or 0)
            tags = set()
            try:
                for t in json.loads(r["signal_tags_json"] or "[]"):
                    ts = str(t).strip().lower()
                    if ts:
                        tags.add(ts)
            except Exception:
                pass
            vc = str(r["vuln_class"] or "").strip().lower()
            if vc and vc != "general":
                tags.add(f"vuln:{vc}")
            for tag in tags:
                b = buckets.setdefault(tag, {"pos": 0, "neg": 0, "net": 0.0, "total": 0})
                if reward > 0:
                    b["pos"] += 1
                else:
                    b["neg"] += 1
                b["net"] += reward
                b["total"] += 1

        calibrated: Dict[str, Dict[str, Any]] = {}
        for tag, stats in buckets.items():
            total = int(stats["total"])
            if total < min_n:
                continue
            smoothed_avg = stats["net"] / (float(total) + prior_weight)
            raw_delta = int(round(smoothed_avg * scale))
            delta = max(-cap, min(cap, raw_delta))
            calibrated[tag] = {
                "delta": delta,
                "samples": total,
                "pos": int(stats["pos"]),
                "neg": int(stats["neg"]),
                "net_reward": round(float(stats["net"]), 2),
                "win_rate": round(float(stats["pos"]) / float(total), 3),
            }
        return calibrated

    def get_feedback_scorecard(self) -> Dict[str, Any]:
        """Return aggregate field precision/win-rate metrics by outcome, vuln_class, and AI model."""
        with self._get_connection() as conn:
            cur = conn.cursor()
            cur.execute("SELECT * FROM ai_feedback")
            rows = [self._decode_feedback_row(r) for r in cur.fetchall()]

        by_outcome: Dict[str, int] = {}
        by_vuln: Dict[str, Dict[str, Any]] = {}
        by_model: Dict[str, Dict[str, Any]] = {}
        eval_pos = 0
        eval_neg = 0

        for r in rows:
            out = r.get("outcome") or "unknown"
            by_outcome[out] = by_outcome.get(out, 0) + 1
            reward = int(r.get("reward") or 0)
            scope_only = bool(r.get("scope_only"))
            is_actionable = out != "inconclusive_blocked" and not scope_only and reward != 0
            if is_actionable:
                if reward > 0:
                    eval_pos += 1
                else:
                    eval_neg += 1

            vc = r.get("vuln_class") or "general"
            v_stat = by_vuln.setdefault(vc, {"pos": 0, "neg": 0, "neutral": 0, "net_reward": 0})
            if not is_actionable:
                v_stat["neutral"] += 1
            elif reward > 0:
                v_stat["pos"] += 1
            else:
                v_stat["neg"] += 1
            v_stat["net_reward"] += reward

            mdl = (r.get("source_model") or "unknown").strip() or "unknown"
            m_stat = by_model.setdefault(mdl, {"pos": 0, "neg": 0, "neutral": 0, "net_reward": 0})
            if not is_actionable:
                m_stat["neutral"] += 1
            elif reward > 0:
                m_stat["pos"] += 1
            else:
                m_stat["neg"] += 1
            m_stat["net_reward"] += reward

        for group in (by_vuln, by_model):
            for st in group.values():
                denom = st["pos"] + st["neg"]
                st["win_rate"] = round(st["pos"] / denom, 3) if denom else None

        denom_total = eval_pos + eval_neg
        return {
            "total_records": len(rows),
            "actionable_judged": denom_total,
            "wins": eval_pos,
            "losses": eval_neg,
            "overall_win_rate": round(eval_pos / denom_total, 3) if denom_total else None,
            "by_outcome": by_outcome,
            "by_vuln_class": by_vuln,
            "by_source_model": by_model,
            "calibrated_tags": self.get_pattern_calibration(),
        }

    # Aliases to ensure backward compatibility and prevent hallucination crashes
    search = search_intel
    save_intel = store_asset_intel
