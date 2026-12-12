"""
ArchRecon AI Cognitive Layer
Autonomous reconnaissance reasoning, dynamic priority scoring, and recursive loop triggers.
"""

from ai.schemas import (
    AIReconHandoff,
    TargetAssetContext,
    SignalMetrics,
    TriggerFlag,
    AllocationStrategy
)
from ai.sanitization import (
    sanitize_target_payload,
    robust_extract_json,
    calculate_shannon_entropy
)
from ai.priority_engine import (
    compute_signal_score,
    compute_roi_score,
    compute_final_priority,
    apply_geometric_decay,
    determine_strategy,
    evaluate_target_priority
)
from ai.cognitive_client import (
    CognitiveClient,
    KeyPool,
    DEEP_PRIORITY_THRESHOLD,
    normalize_openai_endpoint,
    resolve_tier_config,
)
from ai.tool_adapters import ToolAdapters
from ai.recursive_orchestrator import RecursiveOrchestrator
from ai.memory_store import MemoryStore
from ai.tactical_executor import TacticalExecutor
from ai.schemas import TacticalActionType, TacticalExecutionResult, VerifiedPoC
from ai.agent_tools import get_tool_schemas, dispatch_tool
from ai.agent_loop import AgentBrain, AgentReport, AutonomousAgentOrchestrator
from ai.oracle_verifier import OracleDecision, OracleSet, OracleVerdict
from ai.critic_gate import CriticGate, CriticReview, CriticVerdict
from ai.secret_scanner import scan_text_for_secrets
from ai.playbooks import build_targeted_playbooks, build_agent_briefing_sections
from ai.report_drafts import (
    audit_report_for_ai_slop,
    compute_cvss31_base,
    generate_critic_verified_draft,
    infer_cvss31_assessment,
    verify_asset_in_scope,
)
from ai.feedback_loop import (
    FieldOutcome,
    FieldVerdictSubmission,
    compute_finding_id,
    export_pending_queue,
    submit_field_verdict,
    submit_verdict_batch,
)

__all__ = [
    "AIReconHandoff",
    "TargetAssetContext",
    "SignalMetrics",
    "TriggerFlag",
    "AllocationStrategy",
    "TacticalActionType",
    "TacticalExecutionResult",
    "VerifiedPoC",
    "sanitize_target_payload",
    "robust_extract_json",
    "calculate_shannon_entropy",
    "compute_signal_score",
    "compute_roi_score",
    "compute_final_priority",
    "apply_geometric_decay",
    "determine_strategy",
    "evaluate_target_priority",
    "CognitiveClient",
    "KeyPool",
    "DEEP_PRIORITY_THRESHOLD",
    "normalize_openai_endpoint",
    "resolve_tier_config",
    "ToolAdapters",
    "RecursiveOrchestrator",
    "MemoryStore",
    "TacticalExecutor",
    "get_tool_schemas",
    "dispatch_tool",
    "AgentBrain",
    "AgentReport",
    "AutonomousAgentOrchestrator",
    "OracleDecision",
    "OracleSet",
    "OracleVerdict",
    "CriticGate",
    "CriticReview",
    "CriticVerdict",
    "scan_text_for_secrets",
    "build_targeted_playbooks",
    "build_agent_briefing_sections",
    "audit_report_for_ai_slop",
    "compute_cvss31_base",
    "generate_critic_verified_draft",
    "infer_cvss31_assessment",
    "verify_asset_in_scope",
    "FieldOutcome",
    "FieldVerdictSubmission",
    "compute_finding_id",
    "export_pending_queue",
    "submit_field_verdict",
    "submit_verdict_batch",
]
