"""
ArchRecon Cognitive Engine Schemas (2026 Standards)
Strict data contracts for AI inter-stage communication, scoring, and trigger flags.
"""

from enum import Enum
from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field


class TriggerFlag(str, Enum):
    """Execution trigger flags invoked by the Cognitive Engine."""
    DEEP_JS_AST_ANALYSIS = "deep_js_ast_analysis"
    GRAPHQL_INTROSPECTION_PROBE = "graphql_introspection_probe"
    SHADOW_API_MAPPING = "shadow_api_mapping"
    API_FUZZING = "api_fuzzing"
    SECRET_VALIDATION = "secret_validation"
    PARAM_MINER = "param_miner"
    SHADOW_TUNNEL_PROBE = "shadow_tunnel_probe"
    AUTH_BYPASS_AUDIT = "auth_bypass_audit"
    CORS_MISCONFIG_CHECK = "cors_misconfig_check"
    INTERNAL_IP_ROUTING = "internal_ip_routing"
    MOBILE_APP_MINING = "mobile_app_mining"
    FINGERPRINT_CROSS_PIVOT = "fingerprint_cross_pivot"
    IAC_CONFIG_SCAN = "iac_config_scan"
    POSTMAN_API_HUNTER = "postman_api_hunter"
    SOURCEMAP_CROSS_REF = "sourcemap_cross_ref"
    REST_CONVENTION_REASONING = "rest_convention_reasoning"
    STATE_MACHINE_WORKFLOW = "state_machine_workflow"
    BROWSER_APP_MAPPING = "browser_app_mapping"
    NUCLEI_TEMPLATE_SCAN = "nuclei_template_scan"
    INJECTION_PROBE = "injection_probe"
    OOB_INTERACT_PROBE = "oob_interact_probe"
    AUTH_JWT_AUDIT = "auth_jwt_audit"


class AllocationStrategy(str, Enum):
    """Resource allocation strategy based on final priority score."""
    EXPLOITATION = "EXPLOITATION"  # Final Priority >= 7.0 (80% resources)
    EXPLORATION = "EXPLORATION"    # Final Priority 4.0 - 6.9 (20% resources)
    DISCARD = "DISCARD"            # Final Priority < 4.0 (Deprioritized)


class SignalMetrics(BaseModel):
    """The 4 signal-to-noise pillars evaluated by ArchRecon."""
    js_entropy: float = Field(
        default=1.0, ge=0.0, le=10.0,
        description="Shannon entropy score of JavaScript assets & potential secrets (0.0 - 10.0)"
    )
    api_surface: float = Field(
        default=1.0, ge=0.0, le=10.0,
        description="Complexity and richness of detected API routes/schemas (0.0 - 10.0)"
    )
    exposure: float = Field(
        default=1.0, ge=0.0, le=10.0,
        description="Asset internet exposure, status code, and reachability (0.0 - 10.0)"
    )
    tech_complexity: float = Field(
        default=1.0, ge=0.0, le=10.0,
        description="Technology stack obscurity and vulnerability track record (0.0 - 10.0)"
    )


class TargetAssetContext(BaseModel):
    """Input payload sent to the Cognitive Engine for deep inspection."""
    target_url: str
    status_code: int = 200
    server_banner: Optional[str] = None
    response_headers: Dict[str, str] = Field(default_factory=dict)
    body_snippet: str = ""
    discovered_endpoints: List[str] = Field(default_factory=list)
    detected_tech: List[str] = Field(default_factory=list)
    historical_bug_likelihood: float = Field(
        default=0.5, ge=0.0, le=1.0,
        description="Historical bug likelihood factor for the detected tech stack (0.0 - 1.0)"
    )
    iteration_count: int = Field(default=0, ge=0)
    internal_context: str = Field(
        default="",
        description="Trusted internal ArchRecon scanner context (ArchHunter DFD, skill excerpts, memory, FP routes)"
    )
    feedback_hints: str = Field(
        default="",
        description="Condensed positive exemplars and penalized anti-pattern lessons from verified field outcomes"
    )


class AIReconHandoff(BaseModel):
    """
    Standardized AI Handoff Schema conforming to the 2026 Autonomous Blueprint.
    Enforces strict memory compression, scoring, and recursive tool triggers.
    """
    summary: str = Field(
        ...,
        description="Compressed text representation of core findings (<= 20% original footprint)"
    )
    key_findings: List[str] = Field(
        default_factory=list,
        description="Extracted factual entities (endpoints, tokens, misconfigurations)"
    )
    confidence_score: float = Field(
        ..., ge=0.0, le=1.0,
        description="Confidence level of findings (0.0 - 1.0). If < 0.6, fallback is triggered."
    )
    sanitization_status: str = Field(
        default="verified_clean",
        description="Status of indirect prompt injection inspection ('verified_clean' or 'injection_detected')"
    )
    signal_metrics: SignalMetrics = Field(
        default_factory=SignalMetrics,
        description="The 4 calculated signal score pillars"
    )
    roi_estimation: float = Field(
        ..., ge=0.0, le=10.0,
        description="ROI score (Asset Exposure * Historical Bug Likelihood)"
    )
    final_priority_score: float = Field(
        ..., ge=0.0, le=10.0,
        description="Weighted priority score: (Signal Score * 0.6) + (ROI Score * 0.4)"
    )
    iteration_count: int = Field(
        default=0, ge=0,
        description="Current recursion iteration depth"
    )
    trigger_flags: List[str] = Field(
        default_factory=list,
        description="Active triggers to launch in recursive loop (e.g. deep_js_ast_analysis)"
    )
    suggested_next_actions: str = Field(
        default="",
        description="Specific actionable reconnaissance commands or tool inputs"
    )
    allocation_strategy: AllocationStrategy = Field(
        default=AllocationStrategy.EXPLORATION,
        description="Resource allocation: EXPLOITATION (>=7.0), EXPLORATION (4.0-6.9), or DISCARD (<4.0)"
    )


class TacticalActionType(str, Enum):
    """Specific tactical exploitation/probing actions executed by Phase 5."""
    ORIGIN_DISCOVERY = "origin_discovery"
    WAF_403_BYPASS = "waf_403_bypass"
    SENSITIVE_SURFACE_PROBE = "sensitive_surface_probe"
    AUTH_TOKEN_PROBE = "auth_token_probe"


class TacticalExecutionResult(BaseModel):
    """Result of an autonomous tactical action executed against a target."""
    action_type: str
    target_url: str
    success: bool
    status_code: Optional[int] = None
    evidence: str = ""
    poc_curl: Optional[str] = None
    discovered_items: List[str] = Field(default_factory=list)


class VerifiedPoC(BaseModel):
    """A verified, reproduced Proof-of-Concept ready for bug bounty triage."""
    poc_id: str
    target_url: str
    vulnerability_type: str
    curl_command: str
    status_code: int
    response_evidence: str
    verified_at: str

