"""Minimal, dependency-free LLM client.

Supports OpenAI-compatible chat endpoints (OpenAI, DeepSeek, Kimi/Moonshot,
Zhipu, Ollama's /v1, LM Studio, vLLM, ...) and the Anthropic Messages API.
Everything is configured through environment variables so no key ever lands
in the source tree:

    LLM_PROVIDER   openai | anthropic | none      (default: none)
    LLM_BASE_URL   https://api.deepseek.com  or  http://localhost:11434/v1
    LLM_API_KEY    your key ("ollama" works for a local Ollama server)
    LLM_MODEL      deepseek-chat / claude-sonnet-5 / qwen2.5-coder ...

Only the Python standard library is used (urllib), so the tool runs with no
`pip install` step.
"""
import json
import os
import urllib.request
import urllib.error


class LLMClient:
    def __init__(self, provider=None, base_url=None, api_key=None,
                 model=None, timeout=120):
        self.provider = (provider or os.getenv("LLM_PROVIDER", "none")).lower()
        self.base_url = (base_url or os.getenv("LLM_BASE_URL", "")).rstrip("/")
        self.api_key = api_key or os.getenv("LLM_API_KEY", "")
        self.model = model or os.getenv("LLM_MODEL", "")
        self.timeout = timeout

    @property
    def enabled(self):
        return self.provider in ("openai", "anthropic")

    def _post(self, url, headers, payload):
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def complete(self, system, user):
        """Return the model's text response, or raise RuntimeError on failure."""
        if self.provider == "openai":
            return self._openai(system, user)
        if self.provider == "anthropic":
            return self._anthropic(system, user)
        raise RuntimeError("LLM provider is 'none'; no analysis performed.")

    def _openai(self, system, user):
        base = self.base_url or "https://api.openai.com/v1"
        url = f"{base}/chat/completions"
        headers = {"Content-Type": "application/json",
                   "Authorization": f"Bearer {self.api_key}"}
        payload = {"model": self.model or "gpt-4o-mini",
                   "messages": [{"role": "system", "content": system},
                                {"role": "user", "content": user}],
                   "temperature": 0.1}
        try:
            resp = self._post(url, headers, payload)
            return resp["choices"][0]["message"]["content"]
        except (urllib.error.URLError, KeyError, IndexError) as e:
            raise RuntimeError(f"OpenAI-compatible request failed: {e}")

    def _anthropic(self, system, user):
        base = self.base_url or "https://api.anthropic.com"
        url = f"{base}/v1/messages"
        headers = {"Content-Type": "application/json",
                   "x-api-key": self.api_key,
                   "anthropic-version": "2023-06-01"}
        payload = {"model": self.model or "claude-sonnet-5",
                   "max_tokens": 2048,
                   "system": system,
                   "messages": [{"role": "user", "content": user}]}
        try:
            resp = self._post(url, headers, payload)
            return "".join(b.get("text", "") for b in resp.get("content", []))
        except (urllib.error.URLError, KeyError, IndexError) as e:
            raise RuntimeError(f"Anthropic request failed: {e}")
