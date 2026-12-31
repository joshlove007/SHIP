#!/usr/bin/env bash
# Fails when a blocked name is in the tree, or in any commit of a pull request (files, paths and messages).
# The list comes from the PRIVATE_NAMES Actions secret: one fixed string per line, ignoring case. Neither the list nor
# the text that matched is ever printed, only where it is: the file path and line number.
#   PRIVATE_NAMES  the list
#   BASE, HEAD     the pull request's base and head commits; empty outside pull requests
set -euo pipefail

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
list="$work/list"
matches="$work/matches"
# A blank line would match everything.
printf '%s\n' "${PRIVATE_NAMES:-}" | tr -d '\r' | sed '/^[[:space:]]*$/d' > "$list"
if [ ! -s "$list" ]; then
  echo "::warning::The PRIVATE_NAMES secret isn't set (forks don't get it), so names weren't checked."
  exit 0
fi

found=0
report() { echo "::error::$1"; found=1; }

# git grep exits 1 for no match; anything higher is a failure, and the check must not pass on it.
search() {
  local code=0
  "$@" > "$matches" || code=$?
  [ "$code" -le 1 ] || { echo "::error::The search failed."; exit 2; }
}

# Line numbers of the blocked names in the standard input, left in $matches.
search_text() {
  cat > "$work/text"
  search git -C "$work" grep --no-index -n -a -i -F -f "$list" -- text
}

# check_files <label> [<commit>] [-- <path>...]
check_files() {
  local label="$1" path line _ i
  local paths=() lines=()
  shift
  search git grep -n -z -I -i -F -f "$list" "$@"
  while IFS= read -r -d '' path && IFS= read -r -d '' line && IFS= read -r _; do
    paths+=("${path#"${1:-}":}")
    lines+=("$line")
  done < "$matches"
  for i in "${!paths[@]}"; do
    path="${paths[$i]}"
    search_text <<< "$path"
    [ ! -s "$matches" ] || path="(a file whose path is blocked)"
    report "$label$path:${lines[$i]}"
  done
}

# check_paths <label>, with one path per line on the standard input
check_paths() {
  search_text
  [ ! -s "$matches" ] || report "$1$(wc -l < "$matches" | tr -d ' ') file path(s) contain a blocked name"
}

check_files ""
check_paths "" < <(git -c core.quotePath=false ls-files)

if [ -n "${BASE:-}" ] && [ -n "${HEAD:-}" ]; then
  commits="$(git rev-list "$BASE..$HEAD")"
  for commit in $commits; do
    label="commit ${commit:0:8}: "
    mapfile -d '' -t changed < <(git diff-tree -r -z --root --no-commit-id --name-only --no-renames --diff-filter=AM "$commit")
    if [ "${#changed[@]}" -gt 0 ]; then
      check_files "$label" "$commit" -- "${changed[@]}"
      check_paths "$label" < <(printf '%s\n' "${changed[@]}")
    fi
    search_text < <(git log -1 --format=%B "$commit")
    for line in $(cut -d: -f2 "$matches"); do
      report "${label}message line $line"
    done
  done
fi

if [ "$found" != 0 ]; then
  echo "Use example names instead (example.com, DC01, 192.0.2.x, jane.doe)."
  exit 1
fi
echo "No blocked names found."
