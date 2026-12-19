"""Grade a predictions.jsonl against truth.jsonl. Usage: grade.py truth.jsonl pred1.jsonl [pred2 ...]"""
import json
import sys


def load(path: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in open(path):
        o = json.loads(line)
        out[o["cve_id"]] = o.get("slug") or "none"
    return out


def grade(truth: dict[str, str], path: str) -> None:
    ok = wrong = none_ok = missed = 0
    bad: list[tuple[str, str, str]] = []
    for cve, s in load(path).items():
        t = truth.get(cve, "none")
        if s == "none":
            none_ok += t == "none"
            missed += t != "none"
        elif s == t:
            ok += 1
        else:
            wrong += 1
            bad.append((cve, s, t))
    ans = ok + wrong
    positives = sum(v != "none" for v in truth.values())
    print(path.split("/")[-1], f"correct={ok} wrong={wrong} abstain_ok={none_ok} missed={missed} "
          f"precision={ok / ans if ans else 0:.1%} recall={ok / positives:.1%}")
    for b in bad:
        print("  wrong:", b)


if __name__ == "__main__":
    truth = load(sys.argv[1])
    for p in sys.argv[2:]:
        grade(truth, p)
