r"""Rebuild core/data/oui.tsv.gz from the public IEEE maker list.

Usage:  python scripts/build_oui.py path\to\oui.csv
(Download it from https://standards-oui.ieee.org/oui/oui.csv)
Output is "AABBCC<TAB>Short maker name" per line, gzipped (~400 KB).
"""
import csv
import gzip
import os
import re
import sys

SUFFIX = re.compile(
    r"[,.\s]+(co\.?,?\s*ltd\.?|ltd\.?|inc\.?|incorporated|corporation|corp\.?|gmbh|llc|s\.a\.|"
    r"limited|company|co\.?|pte\.?|plc|ag|bv|b\.v\.|oy|ab|a/s|s\.r\.l\.|srl|technology|technologies)\s*$",
    re.I)


def short(name: str) -> str:
    name = re.sub(r"\s+", " ", name).strip().strip('"')
    for _ in range(3):
        new = SUFFIX.sub("", name).strip(" ,.")
        if new == name or not new:
            break
        name = new
    return name


def main(src: str) -> None:
    out_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "core", "data")
    os.makedirs(out_dir, exist_ok=True)
    lines = []
    with open(src, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row.get("Registry") != "MA-L":
                continue
            prefix = row["Assignment"].strip().upper()
            if len(prefix) == 6:
                lines.append(f"{prefix}\t{short(row['Organization Name'])}")
    lines.sort()
    with gzip.open(os.path.join(out_dir, "oui.tsv.gz"), "wt", encoding="utf-8", compresslevel=9) as g:
        g.write("\n".join(lines))
    print(f"wrote {len(lines)} makers")


if __name__ == "__main__":
    main(sys.argv[1])
