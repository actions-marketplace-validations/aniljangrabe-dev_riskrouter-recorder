"""Check a recorder journal (docs/journal.md).

    python -m riskrouter_recorder.journal verify evidence-journal.jsonl [--receipt checkpoint-bundle.json ...]

Exits 0 when nothing failed. Check each receipt's proof against the log with the verifier."""
import json
import sys

from . import verify_journal

__all__ = ["verify_journal", "main"]


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) < 2 or argv[0] != "verify":
        print("usage: python -m riskrouter_recorder.journal verify <journal.jsonl> [--receipt <bundle.json> ...]", file=sys.stderr)
        return 2
    path, rest, receipts = argv[1], argv[2:], []
    while rest:
        if rest[0] == "--receipt" and len(rest) > 1:
            with open(rest[1], "r", encoding="utf-8") as fh:
                receipts.append(json.load(fh))
            rest = rest[2:]
        else:
            print("unknown argument %s" % rest[0], file=sys.stderr)
            return 2
    with open(path, "r", encoding="utf-8") as fh:
        ok, lines = verify_journal(fh.read(), receipts)
    for status, message in lines:
        print("%-5s %s" % (status, message))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
