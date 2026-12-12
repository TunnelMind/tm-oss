#!/usr/bin/env python3
"""Path -> project dispatch for this monorepo, shared by the justfile and CI.

The project list and each project's path globs live in ONE place:
.github/path-filters.yml (the file dorny/paths-filter reads in CI). This script
reads the same file, so `just affected` locally and the `changes` job in CI
agree on which projects a change touches.

  mono.py projects                 list project names
  mono.py resolve <target>...      target = project name | path | all | changed[=<base>]
  mono.py affected [base] [head]   projects touched by `git diff base...head` (default origin/main...HEAD)
  mono.py match <path>...          projects each path belongs to (used by the path-filter simulation)

A change to any `root` glob turns every project on, like the `root` filter in CI.
No third-party modules: the filter file is a flat `name:` / `  - 'glob'` list.
"""
import fnmatch
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FILTERS = os.path.join(ROOT, ".github", "path-filters.yml")


def load_filters():
    filters, cur = {}, None
    with open(FILTERS, encoding="utf-8") as f:
        for raw in f:
            line = raw.split("#", 1)[0].rstrip()
            if not line.strip():
                continue
            m = re.match(r"^([A-Za-z0-9_-]+):\s*$", line)
            if m:
                cur = m.group(1)
                filters[cur] = []
                continue
            m = re.match(r"^\s+-\s+['\"]?([^'\"]+)['\"]?\s*$", line)
            if m and cur:
                filters[cur].append(m.group(1))
                continue
            sys.exit(f"mono.py: cannot parse {FILTERS}: {raw!r}")
    return filters


def glob_match(path, pattern):
    # picomatch-style: `dir/**` matches everything below dir; `*` stays inside one segment.
    if pattern.endswith("/**"):
        return path.startswith(pattern[:-2])
    rx = re.escape(pattern).replace(r"\*\*/", "(?:.*/)?").replace(r"\*\*", ".*").replace(r"\*", "[^/]*")
    return re.fullmatch(rx, path) is not None


def projects_for(path, filters):
    return [p for p, globs in filters.items() if any(glob_match(path, g) for g in globs)]


def expand(names, filters):
    out = set(names)
    if "root" in out:
        out |= set(filters)
    return sorted(out, key=list(filters).index)


def changed_files(base, head="HEAD"):
    r = subprocess.run(["git", "-C", ROOT, "diff", "--name-only", f"{base}...{head}"],
                       capture_output=True, text=True, check=True)
    return [l for l in r.stdout.splitlines() if l]


def resolve(targets, filters):
    out = []
    for t in targets:
        if t == "all":
            out += list(filters)
        elif t == "changed" or t.startswith("changed="):
            base = t.split("=", 1)[1] if "=" in t else "origin/main"
            for f in changed_files(base):
                out += projects_for(f, filters)
        elif t in filters:
            out.append(t)
        else:
            rel = os.path.relpath(os.path.abspath(t), ROOT) if os.path.exists(t) else t.rstrip("/")
            hit = projects_for(rel, filters) or projects_for(rel + "/x", filters)
            if not hit:
                sys.exit(f"mono.py: {t!r} is not a project or a path inside one")
            out += hit
    return expand(out, filters)


def main(argv):
    filters = load_filters()
    cmd, args = (argv[0], argv[1:]) if argv else ("projects", [])
    if cmd == "projects":
        print("\n".join(filters))
    elif cmd == "resolve":
        print("\n".join(resolve(args or ["all"], filters)))
    elif cmd == "affected":
        base = args[0] if args else "origin/main"
        head = args[1] if len(args) > 1 else "HEAD"
        hit = set()
        for f in changed_files(base, head):
            hit |= set(projects_for(f, filters))
        print("\n".join(expand(hit, filters)))
    elif cmd == "match":
        for p in args:
            print(f"{p}\t{','.join(expand(projects_for(p, filters), filters)) or '-'}")
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
