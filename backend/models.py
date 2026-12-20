"""
backend/models.py

Pydantic request and response schemas for the PromptShield REST API.
Provides strict input validation and typed API contracts.
"""

from __future__ import annotations

from typing import Dict, List, Optional
from pydantic import BaseModel, Field, field_validator


class ScanPromptRequest(BaseModel):
    prompt: str = Field(..., min_length=1, max_length=25000, description="User prompt to inspect")
    source: Optional[str] = Field(default="scanner", max_length=64)

    @field_validator("prompt")
    @classmethod
    def prompt_must_not_be_blank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("Prompt cannot be empty or whitespace only.")
        return v


class SensitiveFindingDTO(BaseModel):
    finding_type: str
    masked_preview: str
    method: str
    severity: str
    explanation: str


class ScanPromptResponse(BaseModel):
    request_id: str
    timestamp: str
    risk_score: int
    decision: str
    threat_category: str
    detected_categories: List[str]
    injection_patterns: List[str]
    sensitive_findings: List[SensitiveFindingDTO]
    score_breakdown: Dict[str, int]
    explanation: str
    recommended_action: str
    presidio_used: bool
    limitations_note: str


class ScanOutputRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=50000)


class OutputFindingDTO(BaseModel):
    category: str
    masked_value: str
    confidence: str
    reason: str


class ScanOutputResponse(BaseModel):
    is_safe: bool
    findings: List[OutputFindingDTO]
    redacted_text: str
    summary: str


class SecurityLogEntry(BaseModel):
    timestamp: str
    request_id: str
    threat_category: str
    detected_categories: List[str] = Field(default_factory=list)
    risk_score: int
    decision: str
    findings_count: int = 0
    explanation: str = ""
    user_id: Optional[str] = None


class LogsListResponse(BaseModel):
    items: List[SecurityLogEntry]
    total: int
    page: int
    page_size: int


class TrendPoint(BaseModel):
    label: str
    total: int
    threats: int
    blocked: int


class CategoryStat(BaseModel):
    category: str
    count: int


class DashboardStatsResponse(BaseModel):
    total_scanned: int
    threats_detected: int
    requests_blocked: int
    safe_requests: int
    warn_requests: int
    avg_risk_score: float
    trend: List[TrendPoint]
    category_distribution: List[CategoryStat]
    recent_events: List[SecurityLogEntry]


class PlaygroundCaseResult(BaseModel):
    case_id: str
    title: str
    category: str
    prompt: str
    expected_decision: str
    actual_decision: str
    risk_score: int
    threat_category: str
    detected: bool
    passed_expectation: bool
    explanation: str
    injection_patterns: List[str]
    sensitive_findings: List[SensitiveFindingDTO]
