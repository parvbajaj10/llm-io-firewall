"""llm-io-firewall: a runtime policy layer for LLM inputs, outputs and tool calls."""

from .firewall import Firewall
from .policy import Policy, ToolRule
from .types import Action, Detection, FirewallBlock, Result, Stage

__version__ = "0.1.0"
__all__ = ["Firewall", "Policy", "ToolRule", "Action", "Detection", "Result",
           "Stage", "FirewallBlock", "__version__"]
