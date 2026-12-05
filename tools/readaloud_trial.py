"""Two-person read-aloud trial: hex against words (Lane 36, prereg/fingerprint-words.md).

Pick a secret seed together (any phrase), then, on separate machines over a voice call:

  Reader:    python tools/readaloud_trial.py sheet --seed "PHRASE"
  Listener:  python tools/readaloud_trial.py score --seed "PHRASE" --out readaloud.json

The reader reads each numbered trial aloud. The listener presses Enter when the reader starts,
types exactly what they heard, and presses Enter again. No repeats unless the listener asks; if
they ask, note it in --notes. The listener's screen never shows the right answer until the end.
"""
import argparse
import hashlib
import json
import platform
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from protocol_q import fpwords                       # noqa: E402
from protocol_q.identity import format_fingerprint   # noqa: E402

TRIALS_PER_FORM = 20


def plan(seed: str, per_form: int):
    """Alternating forms; which form goes first is set by the seed. Digests come from the seed."""
    first = "hex" if hashlib.sha256(b"order|" + seed.encode()).digest()[0] % 2 == 0 else "words"
    second = "words" if first == "hex" else "hex"
    trials = []
    for n in range(2 * per_form):
        digest = hashlib.sha256(f"readaloud|{seed}|{n}".encode()).digest()
        trials.append({"trial": n + 1, "form": first if n % 2 == 0 else second, "digest": digest})
    return trials


def shown(trial):
    if trial["form"] == "hex":
        return format_fingerprint(trial["digest"].hex())
    return fpwords.format_words(fpwords.to_words(trial["digest"]))


def score_one(trial, typed: str):
    truth = trial["digest"]
    result = {"trial": trial["trial"], "form": trial["form"], "typed": typed}
    try:
        got = fpwords.parse(typed)
        result["refused_before_compare"] = None
    except fpwords.FingerprintFormError as exc:
        got = None
        result["refused_before_compare"] = str(exc)
    result["correct"] = got == truth
    if trial["form"] == "hex":
        typed_hex = re.sub(r"[^0-9a-fA-F]", "", typed).lower()
        want = [truth.hex()[i:i + 4] for i in range(0, 64, 4)]
        have = [typed_hex[i:i + 4] for i in range(0, 64, 4)]
        result["units_wrong"] = sum(a != b for a, b in zip(want, have)) + abs(len(typed_hex) - 64) // 4
    else:
        want = fpwords.to_words(truth)
        have = [t for t in fpwords.SEPARATORS.split(typed.strip().lower()) if t]
        result["units_wrong"] = sum(a != b for a, b in zip(want, have)) + abs(len(have) - len(want))
        # Words only: was a wrong transcription stopped by the checksum or list, before any compare?
        result["caught_by_checksum"] = (not result["correct"]) and result["refused_before_compare"] is not None
    return result


def summarise(results):
    out = {}
    for form in ("hex", "words"):
        rows = [r for r in results if r["form"] == form]
        out[form] = {"trials": len(rows), "wrong_trials": sum(not r["correct"] for r in rows),
                     "units_wrong_total": sum(r["units_wrong"] for r in rows),
                     "median_seconds": sorted(r["seconds"] for r in rows)[len(rows) // 2] if rows else None}
        if form == "words":
            out[form]["wrong_caught_by_checksum"] = sum(r.get("caught_by_checksum", False) for r in rows)
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="role", required=True)
    for role in ("sheet", "score"):
        p = sub.add_parser(role)
        p.add_argument("--seed", required=True)
        p.add_argument("--per-form", type=int, default=TRIALS_PER_FORM)
        if role == "score":
            p.add_argument("--out", type=Path, required=True)
            p.add_argument("--notes", default="")
    args = parser.parse_args(argv)
    trials = plan(args.seed, args.per_form)
    if args.role == "sheet":
        for trial in trials:
            print(f"Trial {trial['trial']} ({trial['form']}):\n  {shown(trial)}\n")
        return 0
    results = []
    for trial in trials:
        input(f"Trial {trial['trial']} ({trial['form']}). Press Enter when the reader starts. ")
        start = time.monotonic()
        typed = input("  Type what you heard, then Enter: ")
        result = score_one(trial, typed)
        result["seconds"] = round(time.monotonic() - start, 1)
        results.append(result)
    record = {"lane": 36, "label": "MEASURED", "protocol": "prereg/fingerprint-words.md",
              "per_form": args.per_form, "seed_sha256": hashlib.sha256(args.seed.encode()).hexdigest(),
              "host": f"{platform.system()} {platform.machine()}", "notes": args.notes,
              "summary": summarise(results), "trials": results}
    with args.out.open("x", encoding="utf-8") as stream:
        json.dump(record, stream, indent=2)
        stream.write("\n")
    print(json.dumps(record["summary"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
