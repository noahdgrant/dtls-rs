#!/usr/bin/env bash
# Runs the tests that the pages in conformance/ name, only these, and prints a result for each rule:
#
#   scripts/conformance.sh                              all of them
#   scripts/conformance.sh "RFC 6347"                   those of a document
#   scripts/conformance.sh "RFC 6347, section 4.2"      those of a section, with the ones below it
#   scripts/conformance.sh "RFC 6347, section 4.2.1-3"  those of one rule
#
# The files of tests against OpenSSL, wolfSSL and mbedTLS run only with --interop. Without it the output
# says which rules they are left out of. Fails when a test fails, or when one that a page names did not run.
# --check runs nothing, and checks the pages themselves.
set -euo pipefail
cd "$(dirname "$0")/.."

# In the order of the bytes, also where the locale has another: the totals are in this order.
mapfile -t pages < <(
  LC_ALL=C
  printf '%s\n' CONFORMANCE.md conformance/*.md
)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Awk functions for all below. A name on a page is in backticks and has a `_`. When several tests have
# it, some of the modules that it is in are in front, as many as it takes: `dtls12::a_record_is_taken_once`.
# shellcheck disable=SC2016 # The dollars and backticks are awk's and of the pages.
functions='
  # The modules of a source file, with the test program in front: "refusals::dtls12", or "lib::records".
  function modules_of(path) {
    sub(/^src\//, "lib/", path)
    sub(/^tests\//, "", path)
    sub(/(\/(mod|main|lib))?[.]rs$/, "", path)
    gsub(/\//, "::", path)
    return path
  }
  function names_in(text,   found) {
    while (match(text, /`([a-z0-9_]+::)*[a-z0-9]+(_[a-z0-9]+)+`/)) {
      found = found (found ? " " : "") substr(text, RSTART + 1, RLENGTH - 2)
      text = substr(text, RSTART + RLENGTH)
    }
    return found
  }
  # Gives a test the names that a page can have for it: its own, and with each number of its modules.
  function names_of(path, names,   n, i, name) {
    n = split(path, part, "::")
    name = part[n]
    names[1] = name
    for (i = n - 1; i > 0; i--) names[n - i + 1] = name = part[i] "::" name
    return n
  }
  # Only those that are tests, once `note_test` has had each line of the sources. The others are
  # fields and functions.
  function note_test(   n, i, names) {
    if ($1 != "test") return
    n = names_of($2, names)
    for (i = 1; i <= n; i++) tests[names[i]] = 1
  }
  function tests_in(text,   found, names, i, n) {
    n = split(names_in(text), names, " ")
    for (i = 1; i <= n; i++) if (names[i] in tests) found = found (found ? " " : "") names[i]
    return found
  }'

# What the sources have: whether it is a test, one that is ignored or something else, its name with its
# modules, and whether it is an "interop" test against another library. The pages name fields and functions too.
sources() {
  find src tests -name '*.rs' -not -path '*/target/*' -exec awk "$functions"'
    function found(kind, name) {
      print kind "\t" modules_of(FILENAME) "::" name "\t" (FILENAME ~ /(interop_|ossl|wolfssl|dtls13\/(interop|openssl))[^\/]*$/)
    }
    FNR == 1 { is_test = is_ignored = 0 }
    /^[ \t]*#\[test\]/ { is_test = 1 }
    /^[ \t]*#\[ignore/ { is_ignored = 1 }
    match($0, /^[ \t]*(pub(\([a-z]+\))? )?((async|const) )*fn [a-z0-9_]+/) {
      name = substr($0, RSTART, RLENGTH)
      sub(/.* /, "", name)
      found(!is_test ? "other" : is_ignored ? "ignored" : "test", name)
      is_test = is_ignored = 0
    }
    match($0, /^[ \t]*pub [a-z0-9_]+: /) {
      name = substr($0, RSTART, RLENGTH - 2)
      sub(/.* /, "", name)
      found("other", name)
    }' {} +
}

# Each rule of the pages, and each other line that names a test: where it is, the document, the rule,
# whether we have it, what it says and the names.
rows() {
  awk -F ' *[|] *' "$functions"'
    function row(document, rule, have, text) {
      print FILENAME ":" FNR "\t" document "\t" rule "\t" have "\t" text "\t" names_in($0)
    }
    FNR == 1 { document = substr($0, 3) }
    /^#/ { heading = $0; sub(/^#+ /, "", heading) }
    FILENAME ~ /^conformance/ && $5 ~ /^(Yes|Partly|No|Does not apply)$/ { row(document, $2, $5, $3); next }
    names_in($0) { row("Elsewhere in " FILENAME, "line " FNR, "", heading) }' "${pages[@]}"
}

# Gives each name that a page has the one test it is of, or says what is wrong with it.
resolve() {
  awk -F '\t' "$functions"'
    NR == FNR {
      n = names_of($2, names)
      for (i = 1; i <= n; i++) {
        if ($1 == "test") { count[names[i]]++; is_interop[names[i]] = $3 }
        else if ($1 == "ignored") ignored[names[i]] = 1
        else other[names[i]] = 1
        delete names[i]
      }
      next
    }
    {
      many = split($6, named, " ")
      for (i = 1; i <= many; i++) {
        name = named[i]
        if (name in seen) continue
        seen[name] = 1
        if (count[name] == 1) print name "\t" is_interop[name]
        else if (count[name] > 1) wrong($1 " has the name of more than one test: " name)
        else if (name in ignored) wrong($1 " names a test that is ignored: " name)
        else if (!(name in other)) wrong($1 " names what is not there: " name)
      }
    }
    function wrong(what) { print what > "/dev/stderr"; status = 1 }
    END { exit status }' "$tmp/sources" "$tmp/rows" >"$tmp/tests"
}

# The rows of the pages are complete, and there is no rule twice.
rules_are_whole() {
  awk "$functions"'
    function wrong(what) { print FILENAME ":" FNR ": " what > "/dev/stderr"; status = 1 }
    NR == FNR { note_test(); next }
    /^[ \t]+[|]/ { wrong("a row begins with a space"); next }
    /^#/ { section = $0; sub(/^#+ /, "", section); sub(/ .*/, "", section) }
    FILENAME !~ /^conformance/ || !/^[|]/ || /^[|]-/ || $2 == "Rule" { next }
    NF != 7 { wrong("not as many cells as the table has"); next }
    $2 !~ /^[0-9A-Z][0-9A-Za-z.]*-[0-9]+$/ { wrong("not a section and a number: " $2) }
    index($2, section "-") != 1 { wrong("not in the section of its heading: " $2) }
    seen[FILENAME, $2]++ { wrong("this rule is there twice: " $2) }
    $4 !~ /^(Client|Server|Both)$/ { wrong("nobody that a rule is for: " $4) }
    $5 !~ /^(Yes|Partly|No|Does not apply)$/ { wrong("not an answer: " $5) }
    $5 ~ /^(Yes|Partly)$/ && !tests_in($6) && $6 !~ /No test/ { wrong("no test, and no word of it") }
    $5 !~ /^Yes$/ && $6 == "" { wrong("no reason") }
    END { exit status }' FS='\t' "$tmp/sources" FS=' *[|] *' "${pages[@]}"
}

# The table of totals that the rows of the pages add up to.
totals() {
  awk -F '\t' "$functions"'
    function line(name, of,   i, text) {
      for (i = 1; i <= 4; i++) text = text " " count[of, state[i]] + 0 " |"
      print "| " name " | " count[of] " |" text " " untested[of] + 0 " |"
    }
    BEGIN {
      split("Yes,Partly,No,Does not apply", state, ",")
      print "| Text | Rules | Yes | Partly | No | Does not apply | Yes or partly, and no test |"
      print "|---|---|---|---|---|---|---|"
    }
    NR == FNR { note_test(); next }
    !/^conformance/ || !$4 { next }
    {
      page = $1
      sub(/:.*/, "", page)
      if (!(page in count)) { order[++pages] = page; title[page] = $2 }
      count[page]++; count["All"]++
      count[page, $4]++; count["All", $4]++
      tested = 0
      many = split($6, names, " ")
      for (i = 1; i <= many; i++) if (names[i] in tests) tested = 1
      if ($4 ~ /^(Yes|Partly)$/ && !tested) { untested[page]++; untested["All"]++ }
    }
    END {
      for (i = 1; i <= pages; i++) line("[" title[order[i]] "](" order[i] ")", order[i])
      if (pages > 1) line("All", "All")
    }' "$tmp/sources" "$tmp/rows"
}

# Whether CONFORMANCE.md has this table.
has_table() {
  local right=$1 there
  there=$(awk -v first="${right%%$'\n'*}" '
    $0 == first { on = 1 }
    on && !/^[|]/ { exit }
    on' CONFORMANCE.md)
  if [ "$there" != "$right" ]; then
    printf 'The totals of CONFORMANCE.md are not those of the rows, which are:\n%s\n' "$right" >&2
    return 1
  fi
}

check() {
  local status=0
  resolve || status=1
  rules_are_whole || status=1
  has_table "$(totals)" || status=1
  return "$status"
}

# Leaves the rows that the argument is about.
select_rows() {
  awk -F '\t' -v wanted="$1" '
    BEGIN {
      document = wanted
      if (at = index(wanted, ", section ")) {
        document = substr(wanted, 1, at - 1)
        section = substr(wanted, at + 10)
      }
    }
    wanted == "" { print; next }
    # What is elsewhere has no name to ask for.
    /^conformance/ && $2 == document && (!at || section != "" && ($3 == section ||
      index($3, section ".") == 1 || index($3, section "-") == 1))' "$tmp/rows" >"$tmp/selected"
  if [ ! -s "$tmp/selected" ]; then
    echo "No page has this document, section or rule: $1" >&2
    exit 2
  fi
  awk -F '\t' -v interop="$interop" '
    NR == FNR { n = split($6, names, " "); for (i = 1; i <= n; i++) wanted[names[i]] = 1; next }
    $1 in wanted && (interop || !$2)' "$tmp/selected" "$tmp/tests" >"$tmp/wanted"
}

# From the tests of a program: those that are wanted, each with the name that the pages have for it. A
# module that only holds the tests of a file is left out of the name.
of_these() {
  awk -F '\t' -v program="$1" "$functions"'
    NR == FNR { wanted[$1] = 1; next }
    sub(/: test$/, "") {
      path = program "::" $0
      gsub(/::(tests?|rcgen)::/, "::", path)
      n = names_of(path, names)
      for (i = 1; i <= n; i++) if (names[i] in wanted) print $0 "\t" names[i]
    }' "$tmp/wanted" -
}

run_tests() {
  local binary program names code
  # All programs at once and with the features of scripts/check.sh, so that there is little to build.
  cargo test --locked --tests --no-default-features --features rust-crypto,rcgen,cbc \
    --no-run --message-format=json-render-diagnostics >"$tmp/build"
  sed -nE 's/.*"test":true[^}]*\}.*"executable":"([^"]+)".*/\1/p' "$tmp/build" >"$tmp/binaries"
  while IFS= read -r binary <&3; do
    program=$(basename "$binary")
    program=${program%-*}
    [ "$program" != dtls ] || program=lib
    "$binary" --list 2>/dev/null | of_these "$program" >"$tmp/chosen"
    [ -s "$tmp/chosen" ] || continue
    mapfile -t names < <(cut -f 1 "$tmp/chosen")
    echo "==> tests of $program: ${#names[@]}" >&2
    # What fails is in the results, and what crashed is not there.
    code=0
    "$binary" --exact "${names[@]}" >"$tmp/log" 2>&1 || code=$?
    awk '
      NR == FNR { name[$1] = $2; next }
      /^test .* \.\.\. (ok|FAILED|ignored)/ {
        match($0, /\.\.\. [A-Za-z]+/)
        print name[$2] "\t" substr($0, RSTART + 4, RLENGTH - 4)
      }' "$tmp/chosen" "$tmp/log" >>"$tmp/results"
    sed -n '/^failures:$/,$p' "$tmp/log" >&2
    # The tests may all have passed, and something after them not.
    if [ "$code" -ne 0 ] && ! grep -q '^test .* \.\.\. FAILED' "$tmp/log"; then
      tail -n 20 "$tmp/log" >&2
      echo "The tests of $program ended with exit code $code, and none of them failed" >>"$tmp/broken"
    fi
  done 3<"$tmp/binaries"
}

report() {
  awk -F '\t' '
    FILENAME ~ /results$/ { if (result[$1] != "FAILED") result[$1] = $2; next }
    FILENAME ~ /tests$/ { is_test[$1] = 1; next }
    FILENAME ~ /wanted$/ { is_wanted[$1] = 1; next }
    {
      many = split($6, names, " ")
      passed = failed = missing = left = 0
      problems = ""
      for (i = 1; i <= many; i++) {
        name = names[i]
        if (!(name in is_test)) continue
        how = result[name]
        if (!(name in is_wanted)) left++
        else if (how == "ok") passed++
        else {
          if (how == "FAILED") failed++; else missing++
          problems = problems "\n    " (how == "FAILED" ? how : "did not run") ": " name
        }
      }
      if (failed) what = "FAILED"
      else if (missing) what = "DID NOT RUN"
      else if (passed) what = "passed"
      else if (left) what = "left out"
      else if (!$4) next # Only fields or functions.
      else what = $4 == "Does not apply" ? "-" : "no test"
      if ($2 != document) { document = $2; print "\n" document }
      if (left) $5 = $5 " [left out: " left " against another library]"
      printf "  %-11s  %-14s  %-9s  %s%s\n", what, $4, $3, $5, problems
      sum[what]++
      without += left > 0
    }
    END {
      printf "\n%d passed, %d failed, %d did not run, %d have no test, %d do not apply",
        sum["passed"], sum["FAILED"], sum["DID NOT RUN"], sum["no test"], sum["-"]
      if (without) printf ", %d left out.\n%d name tests against another library, which --interop runs",
        sum["left out"], without
      print ".\nThe first column is about the tests, and the second says whether we meet the rule."
      exit sum["FAILED"] + sum["DID NOT RUN"] > 0
    }' "$tmp/results" "$tmp/tests" "$tmp/wanted" "$tmp/selected"
}

interop=
wanted=
only_check=
for argument in "$@"; do
  case $argument in
    --interop) interop=1 ;;
    --check) only_check=1 ;;
    -*)
      echo "There is no $argument. The top of scripts/conformance.sh says what there is." >&2
      exit 2
      ;;
    *)
      if [ -n "$wanted" ]; then
        echo "One document, section or rule at a time, in quotes." >&2
        exit 2
      fi
      wanted=$argument
      ;;
  esac
done

sources >"$tmp/sources"
rows >"$tmp/rows"
if [ -n "$only_check" ]; then
  check
  exit
fi
resolve
select_rows "$wanted"
: >"$tmp/results"
: >"$tmp/broken"
if [ -s "$tmp/wanted" ]; then run_tests; fi
status=0
report || status=1
if [ -s "$tmp/broken" ]; then
  cat "$tmp/broken"
  status=1
fi
exit "$status"
