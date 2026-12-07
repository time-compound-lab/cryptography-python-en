"""Run the code from any chapter.

    python3 run.py 5     run Chapters 1-4 silently, then run Chapter 5
    python3 run.py B     run Chapters 1-16 silently, then Appendix B (solutions)

In the book, all the code goes into one file, crypto.py, added in book order.
Later chapters use the functions and variables made in earlier ones. So this
runs the earlier chapters' files first in the same namespace, then the chosen one.
"""
import contextlib
import io
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent / "chapters"
LAST = 16


def run(path, ns):
    code = compile(path.read_text(encoding="utf-8"), str(path), "exec")
    exec(code, ns)


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return
    arg = sys.argv[1].upper()
    target = LAST + 1 if arg == "B" else int(arg)
    ns = {"__name__": "__main__"}
    with contextlib.redirect_stdout(io.StringIO()):
        for n in range(1, min(target, LAST + 1)):
            run(HERE / f"ch{n:02d}.py", ns)
    run(HERE / ("appB.py" if arg == "B" else f"ch{target:02d}.py"), ns)


if __name__ == "__main__":
    main()
