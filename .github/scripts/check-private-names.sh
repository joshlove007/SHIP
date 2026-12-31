#!/usr/bin/env bash
# Fails when a blocked name is in a tracked file or its path, in any commit of a pull request (files, paths and messages,
# merges too), or in the pull request's title, body or branch name.
# The list comes from the PRIVATE_NAMES Actions secret: one fixed string per line, ignoring case. Neither the list nor
# the text that matched is ever printed, only where it is: the file path and line number.
# UTF-16 text is decoded. Binary files are searched for the names as plain or two-byte text, but nothing can read words in
# a picture, so images are listed for a person to check.
#   PRIVATE_NAMES                   the list
#   BASE, HEAD                      the pull request's base and head commits; empty outside pull requests
#   HEAD_REPO                       the repository the pull request comes from
#   PR_TITLE, PR_BODY, PR_BRANCH    the pull request's own text
set -euo pipefail

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
list="$work/list"
matches="$work/matches"
# Spaces around a line would stop it matching, and a blank line would match everything.
printf '%s\n' "${PRIVATE_NAMES:-}" | tr -d '\r' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//; /^$/d' > "$list"
if [ ! -s "$list" ]; then
  # Only a pull request from a fork, Dependabot, and a fork's own runs don't get the secret. Anywhere else it's missing.
  if [ "${GITHUB_REPOSITORY:-}" = "joshlove007/SHIP" ] && [ "${GITHUB_ACTOR:-}" != "dependabot[bot]" ] &&
     { [ -z "${HEAD_REPO:-}" ] || [ "$HEAD_REPO" = "$GITHUB_REPOSITORY" ]; }; then
    echo "::error::The PRIVATE_NAMES secret is missing or empty, so names couldn't be checked."
    exit 1
  fi
  echo "::warning::The PRIVATE_NAMES secret isn't set (forks and Dependabot don't get it), so names weren't checked."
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

# The standard input's lines that hold a blocked name are left in $matches, as text:<line>:<content>.
search_text() {
  cat > "$work/text"
  search git -C "$work" grep --no-index -n -a -i -F -f "$list" -- text
}

# A path as it may be printed.
shown() {
  search_text <<< "$1"
  if [ -s "$matches" ]; then printf '(a file whose path is blocked)'; else printf '%s' "$1"; fi
}

# check_files <label> [<commit>] [-- <path>...]: the text files, as tracked (no commit) or as that commit has them.
check_files() {
  local label="$1" commit="" path line _ i
  local paths=() lines=()
  shift
  if [ $# -gt 0 ] && [ "$1" != "--" ]; then commit="$1"; fi
  if [ -z "$commit" ]; then set -- --cached "$@"; fi
  search git grep -n -z -I -i -F -f "$list" "$@"
  while IFS= read -r -d '' path && IFS= read -r -d '' line && IFS= read -r _; do
    paths+=("${path#"$commit":}")
    lines+=("$line")
  done < "$matches"
  for i in "${!paths[@]}"; do
    report "$label$(shown "${paths[$i]}"):${lines[$i]}"
  done
}

# check_binaries <label> <commit or empty> <path>...: the files git doesn't treat as text.
check_binaries() {
  local label="$1" commit="$2" path line start
  shift 2
  local -A text=()
  local revision=(--cached)
  if [ -n "$commit" ]; then revision=("$commit"); fi
  search git grep -I --name-only -z -e '' "${revision[@]}"
  while IFS= read -r -d '' path; do text["${path#"$commit":}"]=1; done < "$matches"
  for path in "$@"; do
    [ -z "${text[$path]:-}" ] || continue
    git cat-file blob "$commit:$path" > "$work/blob"
    [ -s "$work/blob" ] || continue
    start="$(head -c 2 "$work/blob" | od -An -tx1 | tr -d ' \n')"
    if [ "$start" = "fffe" ] || [ "$start" = "feff" ]; then
      search_text < <(iconv -f UTF-16 -t UTF-8 "$work/blob")
      cut -d: -f2 "$matches" > "$work/lines"
      while read -r line; do report "$label$(shown "$path"):$line"; done < "$work/lines"
      continue
    fi

    search_text < "$work/blob"
    if [ ! -s "$matches" ]; then search_text < <(tr -d '\000' < "$work/blob"); fi
    [ ! -s "$matches" ] || report "$label$(shown "$path") (binary)"
    case "${path,,}" in
      *.png | *.jpg | *.jpeg | *.gif | *.webp | *.ico | *.bmp | *.pdf)
        [ -n "$commit" ] || echo "Words in pictures aren't checked, look at it: $(shown "$path")" ;;
    esac
  done
}

# check_paths <label>, with one path per line on the standard input
check_paths() {
  search_text
  [ ! -s "$matches" ] || report "$1$(wc -l < "$matches" | tr -d ' ') file path(s) contain a blocked name"
}

# Every tracked file.
mapfile -d '' -t tracked < <(git ls-files -z)
check_files ""
check_binaries "" "" "${tracked[@]}"
check_paths "" < <(printf '%s\n' "${tracked[@]}")

# Every commit of the pull request, so a name added and then removed doesn't stay in history.
if [ -n "${BASE:-}" ] && [ -n "${HEAD:-}" ]; then
  commits="$(git rev-list "$BASE..$HEAD")"
  for commit in $commits; do
    label="commit ${commit:0:8}: "
    # -m compares a merge with each parent, or what was typed while resolving it would go unseen.
    mapfile -d '' -t changed < <(git diff-tree -m -r -z --root --no-commit-id --name-only --no-renames --diff-filter=AMT "$commit" | sort -z -u)
    if [ "${#changed[@]}" -gt 0 ]; then
      # In batches: a command line holds only so much.
      for ((start = 0; start < ${#changed[@]}; start += 100)); do
        check_files "$label" "$commit" -- "${changed[@]:start:100}"
      done
      check_binaries "$label" "$commit" "${changed[@]}"
      check_paths "$label" < <(printf '%s\n' "${changed[@]}")
    fi
    search_text < <(git log -1 --format=%B "$commit")
    for line in $(cut -d: -f2 "$matches"); do
      report "${label}message line $line"
    done
  done
fi

for part in "title:PR_TITLE" "body:PR_BODY" "branch name:PR_BRANCH"; do
  variable="${part##*:}"
  search_text <<< "${!variable:-}"
  for line in $(cut -d: -f2 "$matches"); do
    report "pull request ${part%:*}: line $line"
  done
done

if [ "$found" != 0 ]; then
  echo "Use example names instead (example.com, DC01, 192.0.2.x, jane.doe)."
  exit 1
fi
echo "No blocked names found."
