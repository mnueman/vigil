"""Vigil: security-focused pull request review with small, cheap LLMs.

Pipeline (see docs/DESIGN.md):
  diff -> deterministic tripwires -> context building -> review units
       -> specialised LLM hunting passes (sampled) -> clustering
       -> skeptical LLM verification with retrieved context -> scored report
"""

__version__ = "0.1.0"
