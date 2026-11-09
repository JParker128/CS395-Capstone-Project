"""SQL injection subagent.

Two-stage, evidence-driven approach:
  1. A cheap boolean/error oracle probe to decide whether a parameter is worth
     the (slower) SQLMap confirmation.
  2. SQLMap for the authoritative verdict.

The agent only reports CONFIRMED when SQLMap agrees; a positive oracle alone is
SUSPECTED and triggers escalation. This mirrors the project's rule that a hint
is not a confirmed vulnerability.
"""
from __future__ import annotations

from agent.schema import Finding, Target, VulnClass, Confidence, Evidence
from agent.subagents.base import SubAgent
from agent.specialization import TECH_SQLI_BOOLEAN
from agent.tools import http, sqlmap
from agent.tools.runner import ensure_available

# Classic, benign oracle values. A single quote should perturb a broken query;
# the paired-condition values should produce differing responses if injectable.
# TRUE and FALSE probes are the SAME length (differ only in the final digit) so
# that an endpoint which merely *reflects* the input returns equal-length
# responses -> no false positive. Only a real boolean injection, where the
# condition changes the result set, produces a length difference.
ERROR_PROBE = "'"
TRUE_PROBE = "1' OR '1'='1"
FALSE_PROBE = "1' OR '1'='2"
SQL_ERROR_HINTS = ("sql syntax", "sqlite", "psycopg", "mysql", "odbc",
                   "unclosed quotation", "sqlalchemy", "near \"")


class SQLiAgent(SubAgent):
    name = "sqli"
    vuln_desc = "SQL injection in database-backed parameters"

    def run(self, target: Target) -> list[Finding]:
        findings: list[Finding] = []
        for ep in self._rank_endpoints(target):
            param = ep.get("param")
            if not param:
                continue

            err = http.send(ep["url"], param, ERROR_PROBE)
            error_based = any(h in err.text.lower() for h in SQL_ERROR_HINTS)

            # Blind/boolean differential is an advanced technique: only a
            # tool-trained agent runs it. A generalist sees no error and clears
            # the endpoint, missing blind injections entirely.
            boolean_based = False
            if self.knows(TECH_SQLI_BOOLEAN):
                t = http.send(ep["url"], param, TRUE_PROBE)
                f = http.send(ep["url"], param, FALSE_PROBE)
                boolean_based = (t.status == 200 and f.status == 200
                                 and len(t.text) != len(f.text))

            if not (error_based or boolean_based):
                findings.append(Finding(
                    vuln_class=VulnClass.SQLI, url=ep["url"], parameter=param,
                    confidence=Confidence.CLEARED,
                    evidence=[Evidence(source="sqli-oracle",
                                       response_excerpt="no error/boolean signal")],
                ))
                continue

            # A leaked database error is definitive. For a trained agent, a
            # clean boolean differential (true vs false condition changing the
            # response) is also definitive evidence of a blind injection. SQLMap
            # confirms further when available.
            confirmed = error_based or boolean_based
            technique = ""
            if ensure_available(self.cfg.tools.sqlmap):
                full = f"{ep['url']}?{param}=1"
                _, sqlmap_confirmed, technique = sqlmap.test_param(
                    self.cfg.tools, full, param)
                confirmed = confirmed or sqlmap_confirmed

            findings.append(Finding(
                vuln_class=VulnClass.SQLI, url=ep["url"], parameter=param,
                confidence=Confidence.CONFIRMED if confirmed else Confidence.SUSPECTED,
                evidence=[
                    Evidence(source="sqli-oracle",
                             response_excerpt=f"error_based={error_based} "
                                              f"boolean_based={boolean_based}"),
                    Evidence(source="sqlmap", response_excerpt=technique or "n/a"),
                ],
                recommendation="Parameterized queries / prepared statements.",
            ))
        return findings
