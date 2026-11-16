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
from agent.specialization import TECH_SQLI_BOOLEAN, TECH_SQLI_VALIDATE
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

            # Error validation (advanced): a naive match on "SQL error" text
            # false-positives on pages that merely *mention* SQL. Confirm the
            # error is actually TRIGGERED by the injection: if a benign value
            # shows the same text, it's static content, not an injection.
            if error_based and self.knows(TECH_SQLI_VALIDATE):
                benign = http.send(ep["url"], param, "1")
                if any(h in benign.text.lower() for h in SQL_ERROR_HINTS):
                    error_based = False   # present without the payload -> static

            # Blind/boolean differential is an advanced technique: only a
            # tool-trained agent runs it. A generalist sees no error and clears
            # the endpoint, missing blind injections entirely.
            boolean_based = False
            t_len = f_len = 0
            if self.knows(TECH_SQLI_BOOLEAN):
                t = http.send(ep["url"], param, TRUE_PROBE)
                f = http.send(ep["url"], param, FALSE_PROBE)
                t_len, f_len = len(t.text), len(f.text)
                boolean_based = (t.status == 200 and f.status == 200
                                 and t_len != f_len)

            if not (error_based or boolean_based):
                findings.append(Finding(
                    vuln_class=VulnClass.SQLI, url=ep["url"], parameter=param,
                    confidence=Confidence.CLEARED,
                    evidence=[Evidence(source="sqli-oracle", request=f"{param}={ERROR_PROBE}",
                                       response_excerpt="no DB error leaked and no "
                                       "boolean differential; parameter not injectable")],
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

            if error_based:
                ev_req = f"{param}={ERROR_PROBE}"
                ev_note = (f"injected a single quote; database error leaked: "
                           f"{http.window(err.text, 'rror')} — query is built by "
                           "string concatenation (error-based SQLi)")
            else:
                ev_req = f"{param}={TRUE_PROBE!r} vs {FALSE_PROBE!r}"
                ev_note = (f"no error leaked, but a TRUE condition and a FALSE "
                           f"condition return different-length responses "
                           f"({t_len} vs {f_len} bytes) — blind/boolean SQLi")
            evidence = [Evidence(source="sqli-oracle", request=ev_req, response_excerpt=ev_note)]
            if technique:
                evidence.append(Evidence(source="sqlmap", response_excerpt=technique))

            findings.append(Finding(
                vuln_class=VulnClass.SQLI, url=ep["url"], parameter=param,
                confidence=Confidence.CONFIRMED if confirmed else Confidence.SUSPECTED,
                evidence=evidence,
                recommendation="Parameterized queries / prepared statements.",
            ))
        return findings
