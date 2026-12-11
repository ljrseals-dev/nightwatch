"""nightwatch - an on-duty night-shift IT attendant. Stdlib only.

Behaves like a good overnight operator:
  * polls lightly; backs off when quiet, tightens when something is wrong
  * confirms before alarming (flap suppression), alerts only on STATE CHANGE
  * re-reminds on unresolved problems, rate-limits its own noise
  * keeps a tamper-evident, hash-chained duty log
  * optional allow-listed remediation (OFF by default, cooldown + per-shift cap)
  * writes a morning handoff report at end of shift
Usage: nightwatch.py run|once|report -c config.json
"""
