"""Process every ticket in data/tickets from the command line."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from aerotriage.config import load_settings  # noqa: E402
from aerotriage.pipeline import Pipeline  # noqa: E402


def main() -> int:
    settings = load_settings()
    pipe = Pipeline(settings)
    print(f"Provider {pipe.gateway.provider_name}, model {pipe.gateway.model_name}, persona {pipe.gateway.persona or 'n/a'}")
    print(f"Governance fingerprint {pipe.fingerprint()[:12]}")
    print()
    print(f"{'Ticket':<9}{'Category':<20}{'Action':<32}{'Policy':<13}{'Rule':<30}Work items")
    print("-" * 115)

    def show(number: int, total: int, ticket_id: str, result: dict) -> None:
        policy = result.get("policy") or {}
        outcome = policy.get("outcome") or "failed"
        print(
            f"{ticket_id:<9}{str(result['category']):<20}{str(result['action']):<32}"
            f"{outcome:<13}{str(policy.get('rule_id') or result.get('review_reason')):<30}{len(result['work_items'])}"
        )

    summary = pipe.run_batch(progress=show)
    print()
    print(f"Run {summary['run_id']}: {summary['tickets']} tickets, {summary['sent_to_human']} waiting for a person.")
    print(f"Work items are in {settings.outbox_dir.relative_to(settings.root)}/ and the audit log is {settings.audit_path.relative_to(settings.root)}.")
    print("Next: python evaluator.py")
    return 0


if __name__ == "__main__":
    sys.exit(main())
