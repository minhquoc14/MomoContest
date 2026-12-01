"""Lớp trừu tượng nhà cung cấp AI: đổi OpenAI ↔ Anthropic qua biến AI_PROVIDER, không phải viết lại hệ thống.

An toàn prompt injection:
- Nội dung website/APK luôn được bọc trong thẻ <untrusted_...> và system prompt nói rõ đó là DỮ LIỆU.
- Lời gọi phân tích (Tầng 4, 6, 7) KHÔNG được trao công cụ nào → nội dung độc không thể kích hoạt hành động.
- Trợ lý (Phần IV) chỉ có công cụ CHỈ ĐỌC, tham số được kiểm tra ở backend.
- Đầu ra luôn được parse + kiểm schema + đối chiếu bằng chứng bằng code trước khi lưu.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable

from app.core.config import get_settings

# Giá ước tính USD / 1 triệu token (input, output) – chỉ để hiển thị chi phí ước tính
PRICES = {
    "gpt-4.1-mini": (0.40, 1.60), "gpt-4.1": (2.00, 8.00), "gpt-4o-mini": (0.15, 0.60), "gpt-4o": (2.50, 10.00),
    "gpt-5-mini": (0.25, 2.00), "gpt-5": (1.25, 10.00),
    "claude-opus-5-5": (4.00, 20.00), "claude-sonnet-5-5": (2.00, 10.00), "claude-haiku-5-5": (0.10, 0.50),
}


@dataclass
class Part:
    kind: str  # "text" | "image"
    text: str | None = None
    image_png: bytes | None = None
    label: str | None = None


@dataclass
class AIMeta:
    provider: str
    model: str
    latency_ms: int
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float | None = None
    raw_text: str = ""


@dataclass
class ToolSpec:
    name: str
    description: str
    parameters: dict  # JSON schema
    fn: Callable[[dict], Any]


@dataclass
class ToolRunResult:
    text: str
    trace: list[dict] = field(default_factory=list)
    meta: AIMeta | None = None


class AIUnavailable(Exception):
    pass


class AIProvider:
    name = "base"

    def complete_json(self, system: str, parts: list[Part], max_tokens: int = 2000, model: str | None = None) -> tuple[dict, AIMeta]:
        raise NotImplementedError

    def run_tools(self, system: str, messages: list[dict], tools: list[ToolSpec], max_steps: int = 6) -> ToolRunResult:
        raise NotImplementedError


def estimate_cost(model: str, tin: int, tout: int) -> float | None:
    for k, (pi, po) in PRICES.items():
        if model.startswith(k):
            return round(tin / 1e6 * pi + tout / 1e6 * po, 6)
    return None


def parse_json_loose(text: str) -> dict:
    """Parse JSON từ câu trả lời; chấp nhận khối ```json```. Ném ValueError nếu không hợp lệ."""
    t = text.strip()
    m = re.search(r"```(?:json)?\s*(\{.*\})\s*```", t, re.S)
    if m:
        t = m.group(1)
    else:
        a, b = t.find("{"), t.rfind("}")
        if a >= 0 and b > a:
            t = t[a:b + 1]
    return json.loads(t)


def untrusted(tag: str, content: str, limit: int = 12000) -> str:
    content = (content or "")[:limit]
    # vô hiệu hoá thẻ đóng giả mạo bên trong nội dung
    content = re.sub(rf"</?\s*untrusted_{tag}\s*>", "[thẻ bị lọc]", content, flags=re.I)
    return f"<untrusted_{tag}>\n{content}\n</untrusted_{tag}>"


_provider: AIProvider | None = None


def get_provider() -> AIProvider:
    global _provider
    if _provider is not None:
        return _provider
    s = get_settings()
    if s.ai_provider == "anthropic":
        from app.ai.anthropic_provider import AnthropicProvider
        _provider = AnthropicProvider()
    elif s.ai_provider == "openai":
        from app.ai.openai_provider import OpenAIProvider
        _provider = OpenAIProvider()
    else:
        raise AIUnavailable("Chưa cấu hình nhà cung cấp AI (AI_PROVIDER)")
    return _provider


def ai_status() -> dict:
    s = get_settings()
    key = s.openai_api_key if s.ai_provider == "openai" else s.anthropic_api_key if s.ai_provider == "anthropic" else None
    import os
    key = key or (os.getenv("OPENAI_API_KEY") if s.ai_provider == "openai" else os.getenv("ANTHROPIC_API_KEY"))
    model = (s.openai_vision_model if s.ai_provider == "openai" else s.anthropic_model)
    return {"provider": s.ai_provider, "model": model, "configured": bool(key)}
