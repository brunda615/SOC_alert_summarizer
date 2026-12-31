"""Local Ollama LLM client package."""

from llm.ollama_client import (
    OllamaClient,
    OllamaConnectionError,
    OllamaInvalidJSONError,
    OllamaRawResult,
    build_triage_prompt,
)

__all__ = [
    "OllamaClient",
    "OllamaConnectionError",
    "OllamaInvalidJSONError",
    "OllamaRawResult",
    "build_triage_prompt",
]
