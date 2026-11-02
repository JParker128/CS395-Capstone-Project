"""Self-contained smoke test: start the lab in a thread, assess it, score it.

    python -m eval.smoke_test
"""
from __future__ import annotations

import threading
import time

from werkzeug.serving import make_server

from config import load
from agent.coordinator import Coordinator
from eval.harness import score
from lab.vulnerable_app.app import app


def _serve():
    srv = make_server("127.0.0.1", 5000, app)
    srv.serve_forever()


def main() -> None:
    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    time.sleep(1.0)

    cfg = load()
    cfg.llm.model = "gemma4"            # model offline -> probes still run
    report = Coordinator(cfg).assess("http://127.0.0.1:5000")

    confirmed = [f for f in report["findings"]
                 if f["confidence"] == "confirmed" and f["vuln_class"] != "recon"]
    print("Confirmed (class, url, param):")
    for f in confirmed:
        print(f"  {f['vuln_class']:>7}  {f['url']}  {f['parameter']}")

    sc = score(report)
    print("\nScorecard:")
    for k, v in sc.as_row().items():
        print(f"  {k:>24}: {v}")


if __name__ == "__main__":
    main()
