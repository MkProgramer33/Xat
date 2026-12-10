# Security Guidance

LaTeX source of the thesis document **Security Guidance** for the `xat` chat, `libe2ee`
and the DAG node. Version 1.1, 10 December 2026: git commit `c62dc58` with the changes of
that revision (phones talk to public nodes only).

## Layout

```
security-guidance.tex     main file: preamble, shared macros and diagram styles
sections/01-introduction  scope, target of evaluation, conventions
sections/02-purpose       app purpose and security objectives
sections/03-architecture  components diagram, trust boundaries
sections/03a-enrollment   scheme: enrollment and pinning
sections/03b-sharing      scheme: invites
sections/03c-communication scheme: board, DAG, nodes, delivery
sections/03d-encryption   scheme: Double Ratchet
sections/04-sensitive-data
sections/05-measures
sections/06-cryptography  algorithms and key life cycle
sections/07-threat-model  assumptions, threats, register of weaknesses (W-01 to W-17)
sections/08-dependencies
sections/09-future-work    includes "iPhones as network peers"
sections/A-glossary, B-references, C-evidence, D-deviations (documentation notes)
check_tex.py              static sanity check (no TeX needed)
```

## Compile

**Overleaf:** zip this folder, then *New Project > Upload Project*. Set the main document
to `security-guidance.tex` and the compiler to **pdfLaTeX** (*Menu*).

**Locally** (any standard TeX Live or MacTeX installation), from this folder:

```sh
latexmk -pdf security-guidance.tex
```

or run `pdflatex security-guidance.tex` three times (table of contents and cross
references). `latexmk -c` removes the auxiliary files.

Packages used: inputenc, fontenc, lmodern, geometry, amsmath, array, booktabs, longtable,
enumitem, xcolor, graphicx, listings, tikz (libraries arrows.meta, positioning, fit, backgrounds,
calc, shapes.geometric), hyperref.

## Status of the source

**It has not been compiled**: no TeX toolchain was available where it was written. Run

```sh
python3 check_tex.py
```

to check brace and environment balance, unescaped special characters, non-ASCII
characters, missing inputs and dangling references. It cannot detect layout problems, so
after the first compilation look at the TikZ figures and the long tables for overlaps or
overfull lines.

## Maintaining

- Every technical claim refers to the baseline commit. After changing code, re-check the
  affected sections and update the commit, the date and Appendix C.
- Weaknesses are defined once with `\wdef{nn}` in `07-threat-model.tex` and referenced
  with `\wref{nn}`.
- Identifiers and paths use `\code{...}` (no spaces inside; underscores need no escape).
  Elsewhere escape `_ % & # $`.
