from __future__ import annotations

import base64
import json
import os
import time

from openai import OpenAI

from app.ai.provider import AIMeta, AIProvider, AIUnavailable, Part, ToolRunResult, ToolSpec, estimate_cost, parse_json_loose
from app.core.config import get_settings


class OpenAIProvider(AIProvider):
    name = "openai"

    def __init__(self):
        s = get_settings()
        key = s.openai_api_key or os.getenv("OPENAI_API_KEY")
        if not key:
            raise AIUnavailable("Thiếu OPENAI_API_KEY")
        self.client = OpenAI(api_key=key, timeout=s.ai_timeout_seconds, max_retries=2)
        self.vision_model = s.openai_vision_model
        self.reasoning_model = s.openai_reasoning_model

    def _content(self, parts: list[Part]) -> list[dict]:
        out = []
        for p in parts:
            if p.kind == "text":
                out.append({"type": "text", "text": p.text or ""})
            elif p.kind == "image" and p.image_png:
                if p.label:
                    out.append({"type": "text", "text": p.label})
                b64 = base64.b64encode(p.image_png).decode()
                out.append({"type": "image_url", "image_url": {"url": f"data:image/png;base64,{b64}", "detail": "high"}})
        return out

    def complete_json(self, system, parts, max_tokens=2000, model=None):
        model = model or (self.vision_model if any(p.kind == "image" for p in parts) else self.reasoning_model)
        t = time.time()
        r = self.client.chat.completions.create(
            model=model, max_tokens=max_tokens, temperature=0, response_format={"type": "json_object"},
            messages=[{"role": "system", "content": system}, {"role": "user", "content": self._content(parts)}])
        text = r.choices[0].message.content or ""
        u = r.usage
        meta = AIMeta("openai", model, int((time.time() - t) * 1000), u.prompt_tokens, u.completion_tokens,
                      estimate_cost(model, u.prompt_tokens, u.completion_tokens), text)
        return parse_json_loose(text), meta

    def run_tools(self, system, messages, tools: list[ToolSpec], max_steps=6):
        model = self.reasoning_model
        t0 = time.time()
        tin = tout = 0
        trace = []
        by_name = {tl.name: tl for tl in tools}
        oa_tools = [{"type": "function", "function": {"name": tl.name, "description": tl.description,
                                                      "parameters": tl.parameters}} for tl in tools]
        msgs = [{"role": "system", "content": system}, *messages]
        for _ in range(max_steps):
            r = self.client.chat.completions.create(model=model, messages=msgs, tools=oa_tools, temperature=0.1,
                                                    max_tokens=1800)
            tin += r.usage.prompt_tokens
            tout += r.usage.completion_tokens
            m = r.choices[0].message
            if not m.tool_calls:
                meta = AIMeta("openai", model, int((time.time() - t0) * 1000), tin, tout, estimate_cost(model, tin, tout))
                return ToolRunResult(m.content or "", trace, meta)
            msgs.append({"role": "assistant", "content": m.content, "tool_calls": [tc.model_dump() for tc in m.tool_calls]})
            for tc in m.tool_calls:
                try:
                    args = json.loads(tc.function.arguments or "{}")
                    tool = by_name.get(tc.function.name)
                    result = tool.fn(args) if tool else {"error": "công cụ không tồn tại"}
                except Exception as e:
                    args, result = {}, {"error": f"{type(e).__name__}: {e}"}
                trace.append({"tool": tc.function.name, "args": args, "result_preview": json.dumps(result, ensure_ascii=False, default=str)[:400]})
                msgs.append({"role": "tool", "tool_call_id": tc.id, "content": json.dumps(result, ensure_ascii=False, default=str)[:15000]})
        meta = AIMeta("openai", model, int((time.time() - t0) * 1000), tin, tout, estimate_cost(model, tin, tout))
        return ToolRunResult("Đã đạt giới hạn số bước truy vấn. Hãy thu hẹp câu hỏi.", trace, meta)
