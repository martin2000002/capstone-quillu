"""Cost-raising controls (input filter, output filter, spotlighting); none is a guarantee."""

from .input_rules import FilterDecision, input_filter, normalize
from .limitations import KNOWN_LIMITATIONS
from .output_redaction import REDACTED, output_filter
from .spotlight import plain_docs, spotlight_block, spotlight_docs

__all__ = ["FilterDecision", "KNOWN_LIMITATIONS", "input_filter", "output_filter",
           "spotlight_docs", "spotlight_block", "plain_docs", "normalize", "REDACTED"]
