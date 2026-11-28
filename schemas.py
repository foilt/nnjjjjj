"""Wire format shared by the Android app and the Chrome extension.

Mirrors ai.sourcewise.core.model (Analysis.kt) one-to-one. Unknown request fields are
ignored so older/newer clients keep working; responses may add fields (clients ignore them).
"""
from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, ConfigDict, Field


class _In(BaseModel):
    model_config = ConfigDict(extra="ignore")


class AnalysisMode(str, Enum):
    screen_analysis = "screen_analysis"
    scam_check = "scam_check"
    verify_information = "verify_information"
    find_sources = "find_sources"
    summarize = "summarize"
    ai_content = "ai_content"


class RiskLevel(str, Enum):
    unknown = "unknown"
    low = "low"
    elevated = "elevated"
    high = "high"


class FindingKind(str, Enum):
    warning_sign = "warning_sign"
    confirmed_indicator = "confirmed_indicator"
    claim = "claim"
    info = "info"
    positive_signal = "positive_signal"


class EvidenceLevel(str, Enum):
    none = "none"
    weak = "weak"
    moderate = "moderate"
    strong = "strong"


class SourceKind(str, Enum):
    original = "original"
    corroborating = "corroborating"
    contradicting = "contradicting"
    reference = "reference"


class Finding(BaseModel):
    title: str
    detail: str
    kind: FindingKind
    confidence: float | None = None


class EvidenceAssessment(BaseModel):
    level: EvidenceLevel
    rationale: str


class SourceRef(BaseModel):
    title: str
    url: str
    publisher: str | None = None
    snippet: str | None = None
    kind: SourceKind = SourceKind.reference


class UsageInfo(BaseModel):
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float | None = None


class ImagePayload(_In):
    mime_type: str
    data_base64: str
    width: int = 0
    height: int = 0


class AnalyzeRequest(_In):
    request_id: str = Field(min_length=1, max_length=100)
    mode: AnalysisMode
    platform: str = "android"
    client_version: str = "unknown"
    image: ImagePayload | None = None
    extracted_text: str | None = None
    user_text: str | None = None
    url: str | None = None
    locale: str = "en-US"
    conversation_id: str | None = None


class UrlCheckSummary(BaseModel):
    """Extra (non-contract) field: per-link check results, for clients that want to show them."""
    url: str
    final_url: str | None = None
    domain: str | None = None
    domain_age_days: int | None = None
    threat_matches: list[str] = []
    warning_signs: list[str] = []
    checks_run: list[str] = []


class AnalysisResult(BaseModel):
    request_id: str
    conversation_id: str
    mode: AnalysisMode
    is_demo: bool = False
    risk_level: RiskLevel = RiskLevel.unknown
    summary: str
    findings: list[Finding] = []
    evidence: EvidenceAssessment
    explanation: str
    limitations: list[str] = []
    sources: list[SourceRef] = []
    next_steps: list[str] = []
    usage: UsageInfo | None = None
    url_checks: list[UrlCheckSummary] = []


class ChatRole(str, Enum):
    user = "user"
    assistant = "assistant"


class ChatMessage(_In):
    role: ChatRole
    content: str


class ChatRequest(_In):
    conversation_id: str = Field(min_length=1, max_length=100)
    message: str = Field(min_length=1, max_length=4000)
    mode: AnalysisMode | None = None
    history: list[ChatMessage] = []
    platform: str = "android"


class ChatResponse(BaseModel):
    conversation_id: str
    reply: str
    is_demo: bool = False
    sources: list[SourceRef] = []
    usage: UsageInfo | None = None


class HealthResponse(BaseModel):
    status: str
    version: str
    ai_provider: str
    threat_intel: list[str]
    auth: str


class UrlCheckRequest(_In):
    urls: list[str] = Field(min_length=1, max_length=10)


class UrlCheckResponse(BaseModel):
    results: list[UrlCheckSummary]
    findings: list[Finding]
    limitations: list[str]


class ApiError(BaseModel):
    code: str
    message: str
