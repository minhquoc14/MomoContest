from __future__ import annotations

import base64
import json
import os
import time

import anthropic

from app.ai.provider import AIMeta, AIProvider, AIUnavailable, Part, ToolRunResult, ToolSpec, estimate_cost, parse_json_loose
from app.core.config import get_settings

FALLBACK_BETA = "server-side-fallback-2026-07-01"


class AnthropicProvider(AIProvider):
    """Claude qua SDK chính thức. Mặc định claude-opus-5-5 (thinking luôn bật, điều khiển bằng effort).
    Bật fallbacks phía máy chủ: nếu bộ phân loại an toàn từ chối (vd nội dung mã độc), yêu cầu được chạy lại
    trên model dự phòng trong cùng lời gọi."""
    name = "anthropic"

    def __init__(self):
        s = get_settings()
        key = s.anthropic_api_key or os.getenv("ANTHROPIC_API_KEY")
        self.client = anthropic.Anthropic(api_key=key, timeout=s.ai_timeout_seconds, max_retries=2) if key else anthropic.Anthropic(
            timeout=s.ai_timeout_seconds, max_retries=2)
        self.model = s.anthropic_model

    def _content(self, parts: list[Part]) -> list[dict]:
        out = []
        for p in parts:
            if p.kind == "text":
                out.append({"type": "text", "text": p.text or ""})
            elif p.kind == "image" and p.image_png:
                if p.label:
                    out.append({"type": "text", "text": p.label})
                out.append({"type": "image", "source": {"type": "base64", "media_type": "image/png",
                                                        "data": base64.standard_b64encode(p.image_png).decode()}})
        return out

    def _create(self, **kw):
        try:
            return self.client.beta.messages.create(model=self.model, betas=[FALLBACK_BETA], fallbacks="default",
                                                    output_config={"effort": "low"}, **kw)
        except anthropic.AuthenticationError as e:
            raise AIUnavailable("Khoá Anthropic không hợp lệ") from e

    @staticmethod
    def _text(resp) -> str:
        return "".join(b.text for b in resp.content if getattr(b, "type", "") == "text")

    def complete_json(self, system, parts, max_tokens=2000, model=None):
        t = time.time()
        resp = self._create(max_tokens=max(max_tokens, 4000), system=system + "\nChỉ trả về MỘT đối tượng JSON hợp lệ, không thêm chữ nào khác.",
                            messages=[{"role": "user", "content": self._content(parts)}])
        if resp.stop_reason == "refusal":
            raise AIUnavailable("Mô hình từ chối phân tích nội dung này (refusal)")
        text = self._text(resp)
        u = resp.usage
        meta = AIMeta("anthropic", resp.model, int((time.time() - t) * 1000), u.input_tokens, u.output_tokens,
                      estimate_cost(self.model, u.input_tokens, u.output_tokens), text)
        return parse_json_loose(text), meta

    def run_tools(self, system, messages, tools: list[ToolSpec], max_steps=6):
        t0 = time.time()
        tin = tout = 0
        trace = []
        by_name = {tl.name: tl for tl in tools}
        a_tools = [{"name": tl.name, "description": tl.description, "input_schema": tl.parameters} for tl in tools]
        msgs = [m for m in messages if m["role"] in ("user", "assistant")]
        for _ in range(max_steps):
            resp = self._create(max_tokens=8000, system=system, messages=msgs, tools=a_tools)
            tin += resp.usage.input_tokens
            tout += resp.usage.output_tokens
            if resp.stop_reason == "refusal":
                return ToolRunResult("Mô hình từ chối yêu cầu này.", trace, None)
            if resp.stop_reason != "tool_use":
                meta = AIMeta("anthropic", resp.model, int((time.time() - t0) * 1000), tin, tout, estimate_cost(self.model, tin, tout))
                return ToolRunResult(self._text(resp), trace, meta)
            msgs.append({"role": "assistant", "content": resp.content})  # giữ nguyên cả khối thinking
            results = []
            for b in resp.content:
                if getattr(b, "type", "") != "tool_use":
                    continue
                try:
                    args = dict(b.input or {})
                    tool = by_name.get(b.name)
                    out = tool.fn(args) if tool else {"error": "công cụ không tồn tại"}
                    is_err = False
                except Exception as e:
                    args, out, is_err = {}, {"error": f"{type(e).__name__}: {e}"}, True
                trace.append({"tool": b.name, "args": args, "result_preview": json.dumps(out, ensure_ascii=False, default=str)[:400]})
                results.append({"type": "tool_result", "tool_use_id": b.id, "is_error": is_err,
                                "content": json.dumps(out, ensure_ascii=False, default=str)[:15000]})
            msgs.append({"role": "user", "content": results})
        meta = AIMeta("anthropic", self.model, int((time.time() - t0) * 1000), tin, tout, estimate_cost(self.model, tin, tout))
        return ToolRunResult("Đã đạt giới hạn số bước truy vấn. Hãy thu hẹp câu hỏi.", trace, meta)
