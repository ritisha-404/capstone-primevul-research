"""Build the static site for GitHub Pages from demo/index.html and demo/cases.json.

    python demo/build_site.py site

demo/index.html is written as a page fragment (title, styles, then the page); this wraps it
in a full HTML document so browsers render it in standards mode.
"""
import shutil
import sys
from pathlib import Path

DEMO = Path(__file__).resolve().parent


def main(out: str) -> None:
    dst = Path(out)
    dst.mkdir(parents=True, exist_ok=True)
    src = (DEMO / "index.html").read_text(encoding="utf-8")
    cut = src.index('<div class="nfo">')
    head, body = src[:cut], src[cut:]
    page = ("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1, viewport-fit=cover\">\n"
            "<meta name=\"description\" content=\"Isolating What Helps: a controlled evaluation of program context "
            "and static analysis evidence in LLM vulnerability detection.\">\n"
            f"{head}</head>\n<body>\n{body}\n</body>\n</html>\n")
    (dst / "index.html").write_text(page, encoding="utf-8")
    shutil.copy(DEMO / "cases.json", dst / "cases.json")
    (dst / ".nojekyll").write_text("")
    print(f"site written to {dst}/")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "site")
