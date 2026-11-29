#!/usr/bin/env python3
"""Static sanity check of the LaTeX sources, for machines without a TeX toolchain.

    python3 check_tex.py

Checks, per file: \\begin/\\end nesting, brace balance, math delimiter parity, unescaped
_ ^ # % & outside the places where they are allowed, non-ASCII characters inside
listings, table column counts; and across files: missing \\input targets, duplicate or
undefined labels and weakness identifiers. It does not replace compiling the document.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
MAIN = ROOT / "security-guidance.tex"

# Commands whose braced argument is taken verbatim.
VERBATIM_ARG = r"\\(?:code|url|path)"
# Commands whose first argument is a key, not typeset text.
KEY_ARG = r"\\(?:label|ref|pageref|input|hyperlink|hypertarget|usepackage|usetikzlibrary)"
TABLE_ENVS = {"longtable", "tabular"}
MATH_ENVS = {"equation", "equation*", "align", "align*"}

errors = []


def report(path, line, text):
    errors.append(f"{path.relative_to(ROOT)}:{line}: {text}")


def line_of(text, index):
    return text.count("\n", 0, index) + 1


def blank(match):
    """Same number of newlines, nothing else: keeps line numbers."""
    return "\n" * match.group(0).count("\n")


def braced(text, start):
    """Index just past the group opening at text[start] == '{', or -1."""
    depth = 0
    i = start
    while i < len(text):
        if text[i] == "\\":
            i += 2
            continue
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return -1


def strip_verbatim(path, text):
    for match in re.finditer(r"\\begin\{lstlisting\}(.*?)\\end\{lstlisting\}", text, re.S):
        for offset, char in enumerate(match.group(1)):
            if ord(char) > 127:
                report(path, line_of(text, match.start(1) + offset), f"non-ASCII {char!r} in listing")
    text = re.sub(r"\\begin\{lstlisting\}.*?\\end\{lstlisting\}", blank, text, flags=re.S)
    out, pos = [], 0
    for match in re.finditer(VERBATIM_ARG + r"\{", text):
        if match.start() < pos:
            continue
        end = braced(text, match.end() - 1)
        if end < 0:
            report(path, line_of(text, match.start()), "unterminated verbatim argument")
            continue
        argument = text[match.end():end - 1]
        if match.group(0).startswith("\\code") and re.search(r"\s", argument):
            report(path, line_of(text, match.start()), f"white space inside \\code{{{argument}}} is lost")
        out.append(text[pos:match.start()] + "V")
        pos = end
    out.append(text[pos:])
    return "".join(out)


def strip_comments(text):
    return re.sub(r"(?<!\\)%[^\n]*", "", text)


def check_environments(path, text):
    stack = []
    for match in re.finditer(r"\\(begin|end)\{([^}]*)\}", text):
        kind, name = match.groups()
        line = line_of(text, match.start())
        if kind == "begin":
            stack.append((name, line))
        elif not stack:
            report(path, line, f"\\end{{{name}}} without \\begin")
        else:
            open_name, open_line = stack.pop()
            if open_name != name:
                report(path, line, f"\\end{{{name}}} closes \\begin{{{open_name}}} of line {open_line}")
    for name, line in stack:
        report(path, line, f"\\begin{{{name}}} is never closed")


def check_braces(path, text):
    stack = []
    i = 0
    while i < len(text):
        if text[i] == "\\":
            i += 2
            continue
        if text[i] == "{":
            stack.append(i)
        elif text[i] == "}":
            if stack:
                stack.pop()
            else:
                report(path, line_of(text, i), "unmatched }")
        i += 1
    for index in stack:
        report(path, line_of(text, index), "unmatched {")


def remove_keys(text):
    return re.sub(KEY_ARG + r"(?:\[[^\]]*\])?\{[^{}]*\}", " ", text)


def check_specials(path, text):
    """_ and ^ only in math; # only in macro definitions; & only in tables."""
    # Preamble definitions use #1.
    text = re.sub(r"\\(?:newcommand|renewcommand|newcolumntype)[^\n]*", "", text)
    text = remove_keys(text)
    in_math = False
    environments = []
    i = 0
    while i < len(text):
        match = re.compile(r"\\(begin|end)\{([^}]*)\}").match(text, i)
        if match:
            if match.group(1) == "begin":
                environments.append(match.group(2))
            elif environments:
                environments.pop()
            i = match.end()
            continue
        char = text[i]
        if char == "\\":
            if text[i:i + 2] in ("\\(", "\\["):
                in_math = True
            elif text[i:i + 2] in ("\\)", "\\]") and in_math:
                in_math = False
            elif text[i:i + 2] == "\\\\":
                pass
            i += 2
            continue
        math = in_math or any(e in MATH_ENVS for e in environments)
        if char == "$":
            in_math = not in_math
        elif char in "_^" and not math:
            report(path, line_of(text, i), f"unescaped {char} outside math: ...{text[max(0, i - 25):i + 10]!r}")
        elif char == "#":
            report(path, line_of(text, i), "unescaped #")
        elif char == "&" and not any(e in TABLE_ENVS or e.startswith("align") for e in environments):
            report(path, line_of(text, i), "unescaped & outside a table")
        elif char == "\n" and text[i + 1:i + 2] == "\n" and in_math:
            report(path, line_of(text, i), "paragraph break inside math")
            in_math = False
        i += 1
    if in_math:
        report(path, line_of(text, len(text) - 1), "math mode still open at end of file")


def check_percent(path, raw):
    """A % after a digit is almost always a forgotten escape (it hides the rest of a line)."""
    stripped = re.sub(r"\\begin\{lstlisting\}.*?\\end\{lstlisting\}", blank, raw, flags=re.S)
    for number, line in enumerate(stripped.split("\n"), 1):
        if re.search(r"(?<![\\])\d\s?%", line) and not line.lstrip().startswith("%"):
            report(path, number, "possibly unescaped % after a number")


def check_tables(path, text):
    pattern = re.compile(r"\\begin\{longtable\}\{((?:[^{}]|\{[^{}]*\})*)\}(.*?)\\end\{longtable\}", re.S)
    for match in pattern.finditer(text):
        spec, body = match.groups()
        widths = [float(w) for w in re.findall(r"L\{([0-9.]+)\}", spec)]
        columns = len(widths)
        if columns and sum(widths) > 0.945:
            report(path, line_of(text, match.start()), f"column widths add up to {sum(widths):.2f}")
        offset = match.start(2)
        for row in re.split(r"\\\\", body):
            clean = re.sub(r"\\(?:toprule|midrule|bottomrule|endhead|endfirsthead|endfoot)", "", row).strip()
            if clean:
                cells = len(re.findall(r"(?<!\\)&", remove_keys(clean))) + 1
                for span in re.findall(r"\\multicolumn\{(\d+)\}", clean):
                    cells += int(span) - 1
                if cells != columns:
                    report(path, line_of(text, offset), f"row has {cells} cells, table has {columns}: {clean[:60]!r}")
            offset += len(row) + 2


def main():
    files = [MAIN] + sorted((ROOT / "sections").glob("*.tex"))
    labels, refs, defined, used, inputs = {}, [], {}, [], []
    for path in files:
        raw = path.read_text(encoding="utf-8")
        check_percent(path, raw)
        text = strip_comments(strip_verbatim(path, raw))
        check_environments(path, text)
        check_braces(path, text)
        check_specials(path, text)
        check_tables(path, text)
        for match in re.finditer(r"\\label\{([^}]*)\}", text):
            if match.group(1) in labels:
                report(path, line_of(text, match.start()), f"duplicate label {match.group(1)}")
            labels[match.group(1)] = path
        refs += [(path, line_of(text, m.start()), m.group(1))
                 for m in re.finditer(r"\\(?:page)?ref\{([^}#]*)\}", text)]
        body = re.sub(r"\\newcommand[^\n]*", "", text)
        for match in re.finditer(r"\\wdef\{(\d+)\}", body):
            if match.group(1) in defined:
                report(path, line_of(body, match.start()), f"W-{match.group(1)} defined twice")
            defined[match.group(1)] = path
        used += [(path, line_of(body, m.start()), m.group(1)) for m in re.finditer(r"\\wref\{(\d+)\}", body)]
        inputs += [(path, m.group(1)) for m in re.finditer(r"\\input\{([^}]*)\}", text)]
    for path, line, name in refs:
        if name not in labels:
            report(path, line, f"undefined reference {name}")
    for path, line, number in used:
        if number not in defined:
            report(path, line, f"undefined weakness W-{number}")
    included = set()
    for path, name in inputs:
        target = ROOT / (name if name.endswith(".tex") else name + ".tex")
        included.add(target)
        if not target.exists():
            report(path, 0, f"missing input {name}")
    for path in files[1:]:
        if path not in included:
            report(path, 0, "file is never \\input")

    for error in errors:
        print(error)
    print(f"{len(files)} files, {len(labels)} labels, {len(refs)} references, "
          f"{len(defined)} weaknesses, {len(used)} weakness references: {len(errors)} problem(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
