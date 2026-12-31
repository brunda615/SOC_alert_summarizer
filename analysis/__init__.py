"""Alert analysis helpers: IOC extraction, watchlist matching, and prompt-injection defense."""

from analysis.hunt_queries import (
    defang_ioc,
    defang_iocs_map,
    generate_sigma_lite_rule,
    generate_wazuh_query,
)
from analysis.iocs import extract_iocs, match_watchlist
from analysis.playbooks import ResponsePlaybook, list_all_playbooks, match_playbooks
from analysis.prompt_guard import (
    PromptInjectionResult,
    detect_prompt_injection,
    escape_untrusted_text,
    wrap_untrusted_alert,
)

__all__ = [
    "PromptInjectionResult",
    "ResponsePlaybook",
    "defang_ioc",
    "defang_iocs_map",
    "detect_prompt_injection",
    "escape_untrusted_text",
    "extract_iocs",
    "generate_sigma_lite_rule",
    "generate_wazuh_query",
    "list_all_playbooks",
    "match_playbooks",
    "match_watchlist",
    "wrap_untrusted_alert",
]
