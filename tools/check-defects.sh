#!/bin/sh
#
# check-defects: show that the test suite turns red for each planted defect.
#
# A gate that has never been seen to fail is not known to be a gate. This one
# copies the tree, plants one defect in the copy by an exact textual edit,
# builds it and runs the unit tests, and requires that the run FAIL and that
# the failure name the test written for that defect. It first runs the
# unpatched copy, which must pass: if the control fails, every "caught"
# below would only be a build broken for another reason.
#
# The edit is checked, not assumed. A patch whose anchor text has been
# re-wrapped or renamed matches nothing and would leave a pristine copy
# that passes - reported as a surviving defect, which looks like a gap in
# the tests and is a stale patch - so a patch that did not change the file is
# its own error, named as such.
#
# The verdict is the last thing in this file, and tools/check-defects-selftest.sh
# (one of `make test`'s gates) shows the ways it turns red.
#
# The plants run on parallel workers. Each plant gets a copy of the finished
# control, build directory included, so no two share a file, and the copy is
# deleted as soon as its run ends (its log is kept until the gate ends): the
# gate holds the control and one tree per worker on disk, never one per plant.
# The plant lines below only queue; the queue runs after the last of them.
# Results are printed whole, in the order the plants are listed. A plant with no
# result (its worker died, or its result was lost) did not run, and that is a
# failure. With more than one worker the unpatched copy is also run again for
# each test program and fuzz replay, in among the plants and so under the same
# load: a test that fails there is one that could have "caught" a defect it
# cannot see. (The HPACK table check's run on the unpatched copy is made
# whatever the number of workers: the control does not include it.)
#
# Usage (from the library root, by `make check-defects`):
#   tools/check-defects.sh <make> <build-dir> [make arguments...]
# The make arguments (PREFIX=..., CUTIL_PC=...) are passed to every nested make.
#
# Environment:
#   GHOTI_PLANT_WORKERS   plants run at once. Default: half the CPUs this
#                         process may use, fewer if the memory available (the
#                         machine's, or a control group's limit) does not hold
#                         that many at GHOTI_PLANT_WORKER_MIB each with 1 GiB
#                         to spare; at least 1. Set 1 to run one at a time.
#                         A cap this script cannot read, such as one enforced
#                         by watching resident sizes, needs it set by hand.
#   GHOTI_PLANT_WORKER_MIB  memory one worker is allowed for, default 1024.
#   GHOTI_CHECK_JOBS      the nested makes' -j. Default: the CPUs, at most 4;
#                         a plant's make is also held to the CPUs divided by
#                         the workers (never below 1).
#   GHOTI_PLANT_TIMEOUT   seconds one run (the control, or one plant) may
#                         take; default 900. A run that takes longer is a
#                         failure of this gate, never a pass: a plant that
#                         makes the code hang has not been shown to turn the
#                         tests red, and a hung control proves nothing.
#   GHOTI_PLANT_ONLY      shell patterns, separated by spaces: only the plants
#                         whose names match one are run, and the gate says how many it skipped.
#                         For trying new plants; the gate is the full list.

set -u

MAKE_CMD="${1:?usage: check-defects.sh <make> <build-dir> [make args]}"
BUILD_DIR="${2:?usage: check-defects.sh <make> <build-dir> [make args]}"
shift 2
# Kept in a variable: inside a function "$@" is the function's own arguments.
EXTRA="$*"
LIMIT=${GHOTI_PLANT_TIMEOUT:-900}

# Run a command with the time limit, where the platform has `timeout`; exit
# status 124 means it was stopped at the limit.
bounded() {
  if command -v timeout >/dev/null 2>&1; then
    timeout -k 10 "$LIMIT" "$@"
  else
    "$@"
  fi
}

# The CPUs this process may use: its affinity, cut to a control group's quota.
cpu_count() {
  n=$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)
  if [ -r /sys/fs/cgroup/cpu.max ]; then
    read -r quota period < /sys/fs/cgroup/cpu.max
    case $quota in
      ''|*[!0-9]*) ;;
      *) q=$((quota / period)); [ "$q" -lt "$n" ] && n=$q ;;
    esac
  fi
  [ "$n" -ge 1 ] || n=1
  echo "$n"
}

# MiB that can still be allocated: the machine's MemAvailable, or less if a
# control group above this process has less room (its limit, less what it
# holds that cannot be reclaimed). Prints 0 when neither can be read.
available_mib() {
  have=$(awk '/^MemAvailable:/ { print int($2 / 1024) }' /proc/meminfo 2>/dev/null)
  have=${have:-0}
  group=$(sed -n 's/^0:://p' /proc/self/cgroup 2>/dev/null)
  dir="/sys/fs/cgroup${group%/}"
  while :; do
    if [ -r "$dir/memory.max" ]; then
      limit=$(cat "$dir/memory.max")
      if [ "$limit" != max ]; then
        used=$(cat "$dir/memory.current")
        idle=$(awk '$1 == "inactive_file" { print $2 }' "$dir/memory.stat")
        room=$(( (limit - used + ${idle:-0}) / 1048576 ))
        [ "$room" -lt "$have" ] && have=$room
      fi
    fi
    [ "$dir" = /sys/fs/cgroup ] && break
    dir=${dir%/*}
    case $dir in /sys/fs/cgroup*) ;; *) break ;; esac
  done
  echo "$have"
}

CPUS=$(cpu_count)
JOBS=${GHOTI_CHECK_JOBS:-$CPUS}
case $JOBS in
  ''|*[!0-9]*) JOBS=1 ;;
esac
[ "$JOBS" -gt 4 ] && JOBS=4
[ "$JOBS" -lt 1 ] && JOBS=1
WORKERS=${GHOTI_PLANT_WORKERS:-}
if [ -z "$WORKERS" ]; then
  per=${GHOTI_PLANT_WORKER_MIB:-1024}
  case $per in
    ''|*[!0-9]*|0*)
      printf 'check-defects: GHOTI_PLANT_WORKER_MIB is not a positive number: %s\n' "$per" >&2
      exit 2 ;;
  esac
  WORKERS=$((CPUS / 2))
  fit=$(( ($(available_mib) - 1024) / per ))
  [ "$fit" -lt "$WORKERS" ] && WORKERS=$fit
  [ "$WORKERS" -ge 1 ] || WORKERS=1
fi
case $WORKERS in
  ''|*[!0-9]*|0*)
    printf 'check-defects: GHOTI_PLANT_WORKERS is not a positive number: %s\n' "$WORKERS" >&2
    exit 2 ;;
esac
# The control runs alone, so it is not held to a worker's share.
CARGS="-j$JOBS $EXTRA"
share=$((CPUS / WORKERS))
[ "$share" -ge 1 ] || share=1
[ "$JOBS" -gt "$share" ] && JOBS=$share
MARGS="-j$JOBS $EXTRA"

# The parent make's flags (a jobserver whose descriptors this shell does not
# have, -j, variable overrides) would only confuse the nested makes; what they
# need is passed in MARGS.
unset MAKEFLAGS MFLAGS

ROOT=$(pwd)
SCRATCH="$ROOT/build/defects"
rm -rf "$SCRATCH"
mkdir -p "$SCRATCH"
trap 'rm -rf "$SCRATCH"' EXIT

# A copy of everything the build reads, and NOT of the build tree. Copying the
# object files would save one compile, but this gate runs as a prerequisite of
# `make test`, so under -j the original tree can be half written while it is
# copied: an archive caught mid-write failed the link with "member is not an
# object". The control builds from nothing instead, in its own directory,
# and each defect copies the finished control.
copy_tree() {
  dest=$1
  mkdir -p "$dest"
  for d in src include tests tools pkgconfig documentation examples; do
    [ -e "$ROOT/$d" ] && cp -a "$ROOT/$d" "$dest/"
  done
  cp -a "$ROOT/Makefile" "$ROOT/Doxyfile" "$dest/"
  # A fuzzing run grows the corpus; no unit test reads it.
  rm -rf "$dest/tests/fuzz/corpus"
}

fail=0

copy_tree "$SCRATCH/control"
if ! ( cd "$SCRATCH/control" && bounded "$MAKE_CMD" --no-print-directory test TEST_GATES= $CARGS ) \
    > "$SCRATCH/control.log" 2>&1; then
  printf 'check-defects: the CONTROL (unpatched) copy fails its own tests (or\n' >&2
  printf 'passed the %ss limit), so no\n' "$LIMIT" >&2
  printf 'result below would mean anything. Its log:\n' >&2
  tail -40 "$SCRATCH/control.log" >&2
  exit 1
fi
printf 'check-defects: control passes\n'

QUEUE="$SCRATCH/.queue"
mkdir "$QUEUE"
queued=0
controlled=''
skipped=0
total=0
caught=0
failed_plants=0

# plant <name> <file> <test executable> <expected failing test> <old> <new>
#
# Only the executable that holds the test written for the defect is run: `make
# test` stops at the first executable that fails, so a defect that breaks an
# earlier one as well would otherwise never reach the test named for it.
#
# An <expected failing test> of the form `Suite.Test @ tag` names one assertion:
# the run must print `[check: tag]`, which the test's assertion carries in its
# message and which appears exactly once in the tests, so that a plant caught
# by a precondition, or by another assertion of the same test, is not counted.
# <old> must occur exactly once in <file>.
plant() {
  name=$1 file=$2 exe=$3 expect=$4
  shift 4
  wanted "$name" || return
  case $expect in
    *" @ "*)
      tag="[check: ${expect#* @ }]"
      uses=$(cat "$ROOT"/tests/*.h "$ROOT"/tests/unit/*.cpp | grep -F -c -- "$tag")
      if [ "$uses" -ne 1 ]; then
        printf 'check-defects: %s: %s is in the tests %s times, not once, so a match would not name one assertion\n' \
          "$name" "$tag" "$uses" >&2
        failed_plants=$((failed_plants + 1)); fail=1
        return
      fi
      ;;
  esac
  add "$name" unit "$file" "$exe" "$expect" "$@"
}

# replay_plant <name> <file> <harness> <expected invariant> <old> <new>
#
# A defect only a fuzz harness's invariant sees: the harness named is replayed
# over its committed corpus (the fuzz-replay gate), which has to abort with the
# invariant named.
replay_plant() {
  name=$1 file=$2 exe=$3 expect=$4
  shift 4
  wanted "$name" || return
  add "$name" replay "$file" "$exe" "$expect" "$@"
}

# hpack_plant <name> <file>
#
# Changes one digit of the first hexadecimal number in <file>, a generated
# table, and requires check-hpack-tables to refuse it.
hpack_plant() {
  wanted "$1" || return
  add "$1" hpack "$2" check-hpack-tables ''
}

# Count a plant, and say whether GHOTI_PLANT_ONLY asks for it.
wanted() {
  total=$((total + 1))
  [ -n "${GHOTI_PLANT_ONLY:-}" ] || return 0
  for only in $GHOTI_PLANT_ONLY; do
    # shellcheck disable=SC2254
    case $1 in
      $only) return 0 ;;
    esac
  done
  skipped=$((skipped + 1))
  return 1
}

# add <name> <kind> <file> <program> <expected failure> [<old> <new>]
add() {
  # A plant's tree and log carry its name, and two can be on the go at once.
  if [ -e "$QUEUE/name.$1" ]; then
    printf 'check-defects: %s: two plants have this name\n' "$1" >&2
    failed_plants=$((failed_plants + 1)); fail=1
    return
  fi
  : > "$QUEUE/name.$1"
  # With several workers, the unpatched copy also runs each test program and
  # replay once, just ahead of the first plant that needs it. The table check
  # is not part of the control, so it runs there with one worker as well.
  if [ "$WORKERS" -gt 1 ] || [ "$2" = hpack ]; then
    case " $controlled " in
      *" $2-$4 "*) ;;
      *)
        controlled="$controlled $2-$4"
        enqueue "control-load-$2-$4" "$2" "" "$4" ""
        ;;
    esac
  fi
  enqueue "$@"
}

# enqueue <name> <kind> <file> <program> <expected failure> [<old> <new>]
# <kind> is unit, replay or hpack; no <file> means the unpatched copy.
# Each edit goes to a file of its own, byte for byte.
enqueue() {
  queued=$((queued + 1))
  q="$QUEUE/$queued"
  mkdir "$q"
  printf '%s\n' "$1" "$2" "$3" "$4" "$5" > "$q/meta"
  shift 5
  edits=0
  for edit in "$@"; do
    edits=$((edits + 1))
    printf '%s' "$edit" > "$q/edit.$edits"
  done
  echo "$edits" >> "$q/meta"
}

# Run queued item $1 in a tree of its own. Status 0: the plant was caught (or
# the unpatched copy passed); 1: anything else, said on stderr.
run_one() {
  { IFS= read -r name; IFS= read -r kind; IFS= read -r file; IFS= read -r exe
    IFS= read -r expect; IFS= read -r edits; } < "$QUEUE/$1/meta"
  dir="$SCRATCH/$name"
  cp -a "$SCRATCH/control" "$dir"
  if [ "$kind" = replay ]; then
    mkdir -p "$dir/tests/fuzz/corpus"
    cp -a "$ROOT/tests/fuzz/corpus/$exe" "$dir/tests/fuzz/corpus/"
  fi
  if [ -n "$file" ]; then
    python3 - "$dir/$file" "$kind" "$QUEUE/$1" "$edits" <<'PY'
import re, sys
path, kind, queued, count = sys.argv[1:5]
text = open(path).read()
if kind == "hpack":
    m = re.search(r'0x[0-9a-f]+', text)
    if not m or count != "0":
        sys.exit(3)
    i = m.end() - 1
    text = text[:i] + ('1' if text[i] != '1' else '2') + text[i+1:]
else:
    if count != "2":
        sys.stderr.write("a plant has one <old> and one <new>\n")
        sys.exit(3)
    old, new = (open("%s/edit.%d" % (queued, n), newline="").read()
                for n in (1, 2))
    if text.count(old) != 1:
        sys.stderr.write("anchor matched %d times in %s\n" % (text.count(old), path))
        sys.exit(3)
    text = text.replace(old, new)
open(path, "w").write(text)
PY
    rc=$?
    if [ $rc -ne 0 ]; then
      printf 'check-defects: %s: THE PATCH DID NOT APPLY (stale anchor), nothing was tested\n' "$name" >&2
      rm -rf "$dir"
      return 1
    fi
    if cmp -s "$ROOT/$file" "$dir/$file"; then
      printf 'check-defects: %s: the patched file equals the original\n' "$name" >&2
      rm -rf "$dir"
      return 1
    fi
    # A fresh timestamp, so that make rebuilds the object whatever the clock.
    touch "$dir/$file"
  fi
  what="$exe"
  case $kind in
    replay)
      what="the $exe replay"
      by="the $exe replay ($expect)"
      pattern="http invariant broken: $expect"
      ( cd "$dir" && bounded "$MAKE_CMD" --no-print-directory fuzz-replay \
          FUZZ_REPLAY_NAMES="$exe" $MARGS ) > "$dir.log" 2>&1
      rc=$?
      ;;
    hpack)
      by=$exe
      expect=$exe
      pattern="is not what tools/hpack/gen_tables.py produces"
      ( cd "$dir" && bounded "$MAKE_CMD" --no-print-directory check-hpack-tables $MARGS ) \
        > "$dir.log" 2>&1
      rc=$?
      ;;
    *)
      by=$expect
      case $expect in
        *" @ "*) pattern="\[check: ${expect#* @ }\]" ;;
        *) pattern="FAILED.*$expect" ;;
      esac
      ( cd "$dir" && bounded "$MAKE_CMD" --no-print-directory test TEST_GATES= \
          TEST_EXECUTABLES="$BUILD_DIR/apps/$exe" $MARGS ) > "$dir.log" 2>&1
      rc=$?
      ;;
  esac
  ok=1
  if [ -z "$file" ]; then
    if [ $rc -eq 0 ]; then
      printf 'check-defects: control under load: %s passes\n' "$what"
      ok=0
    else
      printf '\033[0;31mcheck-defects: control under load: %s fails with no defect planted (exit %s), so what it "catches" proves nothing\033[0m\n' \
        "$what" "$rc" >&2
      tail -40 "$dir.log" >&2
    fi
  elif [ $rc -eq 124 ] || [ $rc -eq 137 ]; then
    printf '\033[0;31mcheck-defects: %s: %s did not finish in %ss; a hang is not a caught defect\033[0m\n' \
      "$name" "$what" "$LIMIT" >&2
  elif [ $rc -eq 0 ]; then
    printf '\033[0;31mcheck-defects: %s: %s PASSED with the defect planted\033[0m\n' "$name" "$what" >&2
  elif grep -q -- "$pattern" "$dir.log"; then
    ok=0
    printf 'check-defects: %s: caught by %s\n' "$name" "$by"
  else
    printf '\033[0;31mcheck-defects: %s: the run failed, but not in %s - read %s\033[0m\n' \
      "$name" "$expect" "$dir.log" >&2
    tail -20 "$dir.log" >&2
    touch "$QUEUE/keep"
  fi
  rm -rf "$dir"
  return $ok
}

# A worker takes queued items until none is left unclaimed; mkdir makes the
# claim, so that each item goes to one worker. Its output is kept whole, and
# the status file, renamed into place last, is what says the item ran.
worker() {
  exec < /dev/null
  item=0
  while [ "$item" -lt "$queued" ] && [ ! -e "$QUEUE/stop" ]; do
    item=$((item + 1))
    [ -d "$QUEUE/$item/claim" ] && continue
    mkdir "$QUEUE/$item/claim" 2>/dev/null || continue
    run_one "$item" > "$QUEUE/$item/out" 2> "$QUEUE/$item/err"
    echo $? > "$QUEUE/$item/status.new"
    mv "$QUEUE/$item/status.new" "$QUEUE/$item/status"
  done
}

# Print item $1's output and count its result.
collect() {
  { IFS= read -r name; IFS= read -r kind; IFS= read -r file; } < "$QUEUE/$1/meta"
  verdict=lost
  if [ -f "$QUEUE/$1/status" ]; then
    cat "$QUEUE/$1/out"
    cat "$QUEUE/$1/err" >&2
    read -r verdict < "$QUEUE/$1/status"
  else
    printf '\033[0;31mcheck-defects: %s: DID NOT RUN: there is no result (its worker was lost, or never reached it)\033[0m\n' \
      "$name" >&2
  fi
  if [ -z "$file" ]; then
    [ "$verdict" = 0 ] || fail=1
  elif [ "$verdict" = 0 ]; then
    caught=$((caught + 1))
  else
    failed_plants=$((failed_plants + 1)); fail=1
  fi
}

run_queued() {
  [ "$queued" -gt 0 ] || return 0
  # The control's programs would come along in every copy. One whose path did
  # not match make's rule exactly would be taken as already built and the OLD
  # program run against nothing patched: a green run that planted nothing. So
  # they are removed, and a path that cannot be built is an error.
  rm -rf "$SCRATCH/control/$BUILD_DIR"/apps/test* "$SCRATCH/control/$BUILD_DIR"/apps/*.a \
    "$SCRATCH/control/$BUILD_DIR"/apps/*.so* "$SCRATCH/control/$BUILD_DIR"/apps/fuzz-replay
  printf 'check-defects: %s plants on %s workers, make -j%s each\n' \
    "$((total - skipped))" "$WORKERS" "$JOBS"
  # An interrupted gate lets each worker finish the plant it is on.
  trap 'touch "$QUEUE/stop"; wait; exit 130' INT TERM HUP
  pids=''
  w=0
  while [ "$w" -lt "$WORKERS" ]; do
    w=$((w + 1))
    ( ( worker ); echo $? > "$QUEUE/exit.$w" ) &
    pids="$pids $w:$!"
  done
  next=1
  while [ "$next" -le "$queued" ]; do
    if [ -f "$QUEUE/$next/status" ]; then
      collect "$next"
      next=$((next + 1))
      continue
    fi
    alive=0
    for p in $pids; do
      [ -f "$QUEUE/exit.${p%:*}" ] && continue
      kill -0 "${p#*:}" 2>/dev/null && alive=1
    done
    [ $alive -eq 1 ] || break
    sleep 1
  done
  wait
  # No worker is left: what has no result now did not run.
  while [ "$next" -le "$queued" ]; do
    collect "$next"
    next=$((next + 1))
  done
  w=0
  while [ "$w" -lt "$WORKERS" ]; do
    w=$((w + 1))
    status=none
    [ -f "$QUEUE/exit.$w" ] && read -r status < "$QUEUE/exit.$w"
    if [ "$status" != 0 ]; then
      printf '\033[0;31mcheck-defects: worker %s was lost (exit status %s)\033[0m\n' "$w" "$status" >&2
      fail=1
    fi
  done
  trap - INT TERM HUP
  # A log the lines above say to read outlives the gate.
  [ -e "$QUEUE/keep" ] && trap - EXIT
}

plant accept-cl-and-te src/http/util.c testParser_request \
  'RequestSmuggling.ContentLengthWithTransferEncodingIsCorrupt' \
  '  if (have_te && have_cl) {
    return GHTTP_ERR_CORRUPT;
  }' \
  '  if (have_te && have_cl) {
    have_cl = false;
  }'

plant tunnel-framing-judged src/http/parser.c testParser_response \
  'ResponseUpgrade.WhatFramesABodyIsIgnoredWhereATunnelStarts_Rfc9112_6_1' \
  '  if (!tunnel) {' \
  '  if (status >= 0) {'

plant ignore-header-count src/http/parser.c testLimits \
  'Limits.HeaderCountBoundsTheFieldsAndNotTheStartLine' \
  '      if (c->lines - start_lines > max_fields && c->lines > start_lines) {' \
  '      if (c->lines - start_lines > max_fields && c->lines > start_lines && 0) {'

plant ignore-chunk-size-cap src/http/parser.c testLimits \
  'Limits.ChunkSizeIsCappedByTheDeclaredSizeBeforeAnyOfItIsRead' \
  '  if (size > p->limits.max_chunk_size) {' \
  '  if (0) {'

# Which limit and where (GHTTP_LimitPart): one plant per part, each reporting
# that part as another, so a server would answer it with the wrong status.
plant limit-method-reported-as-target src/http/parser.c testLimits \
  'LimitPart.ALongMethodIsTheMethod_Rfc9112_3' \
  '                                            : GHTTP_LIMIT_PART_METHOD;' \
  '                                            : GHTTP_LIMIT_PART_TARGET;'

plant limit-target-reported-as-start-line src/http/parser.c testLimits \
  'LimitPart.ALongTargetIsTheTarget_Rfc9112_3' \
  '    case RL_TARGET:
      return GHTTP_LIMIT_PART_TARGET;' \
  '    case RL_TARGET:
      return GHTTP_LIMIT_PART_START_LINE;'

plant limit-version-reported-as-target src/http/parser.c testLimits \
  'LimitPart.TheVersionEmptyLinesBeforeAndAStatusLineAreTheStartLine' \
  '    default:
      return GHTTP_LIMIT_PART_START_LINE;
  }' \
  '    default:
      return GHTTP_LIMIT_PART_TARGET;
  }'

plant limit-field-section-reported-as-start-line src/http/parser.c testLimits \
  'LimitPart.AFieldLineTheCountAndTheFinalEmptyLineAreTheFieldSection_Rfc9110_5_4' \
  '  if (c->lines > 0) {
    return GHTTP_LIMIT_PART_FIELD_SECTION;' \
  '  if (c->lines > 0) {
    return GHTTP_LIMIT_PART_START_LINE;'

plant limit-content-length-reported-as-field-section src/http/parser.c testLimits \
  'LimitPart.AContentLengthAChunkAndACloseDelimitedBodyAreTheBody_Rfc9110_15_5_14' \
  '    if (length > p->limits.max_body_bytes) {
      return over(p, GHTTP_LIMIT_PART_BODY, GHTTP_LIMIT_MAX_BODY_BYTES);' \
  '    if (length > p->limits.max_body_bytes) {
      return over(p, GHTTP_LIMIT_PART_FIELD_SECTION, GHTTP_LIMIT_MAX_BODY_BYTES);'

plant limit-chunk-size-reported-as-body src/http/parser.c testLimits \
  'LimitPart.TheSizeOfAChunkIsTheChunkSize' \
  '  if (size > p->limits.max_chunk_size) {
    return over(p, GHTTP_LIMIT_PART_CHUNK_SIZE, GHTTP_LIMIT_MAX_CHUNK_SIZE);' \
  '  if (size > p->limits.max_chunk_size) {
    return over(p, GHTTP_LIMIT_PART_BODY, GHTTP_LIMIT_MAX_CHUNK_SIZE);'

plant limit-chunk-extension-reported-as-chunk-size src/http/parser.c testLimits \
  'LimitPart.ChunkExtensionsAreTheChunkExtension_Rfc9112_7_1_1' \
  '    return over(p, p->sz == SZ_EXT ? GHTTP_LIMIT_PART_CHUNK_EXTENSION
                                   : GHTTP_LIMIT_PART_CHUNK_SIZE,' \
  '    return over(p, GHTTP_LIMIT_PART_CHUNK_SIZE,'

plant limit-trailer-section-reported-as-field-section src/http/parser.c testLimits \
  'LimitPart.TrailerBytesCountAndLinesAreTheTrailerSection' \
  '  if (trailer) {
    return GHTTP_LIMIT_PART_TRAILER_SECTION;
  }' \
  '  if (trailer) {
    return GHTTP_LIMIT_PART_FIELD_SECTION;
  }'

# The limit sites the per-part plants above do not reach: each reports its
# part as another, or loses the order between two checks.
plant limit-chunk-past-the-body-cap-reported-as-chunk-size src/http/parser.c testLimits \
  'LimitPart.AContentLengthAChunkAndACloseDelimitedBodyAreTheBody_Rfc9110_15_5_14' \
  '  if (size > p->limits.max_body_bytes - p->body_total) {
    return over(p, GHTTP_LIMIT_PART_BODY, GHTTP_LIMIT_MAX_BODY_BYTES);' \
  '  if (size > p->limits.max_body_bytes - p->body_total) {
    return over(p, GHTTP_LIMIT_PART_CHUNK_SIZE, GHTTP_LIMIT_MAX_BODY_BYTES);'

plant limit-close-delimited-body-reported-as-start-line src/http/parser.c testLimits \
  'LimitPart.AContentLengthAChunkAndACloseDelimitedBodyAreTheBody_Rfc9110_15_5_14' \
  '        if (room == 0) {
          return over(p, GHTTP_LIMIT_PART_BODY, GHTTP_LIMIT_MAX_BODY_BYTES);' \
  '        if (room == 0) {
          return over(p, GHTTP_LIMIT_PART_START_LINE, GHTTP_LIMIT_MAX_BODY_BYTES);'

plant limit-content-length-beyond-64-bits-reported-as-field-section src/http/parser.c testLimits \
  'LimitPart.ASizeBeyond64BitsIsTheBodyInAChunkAndInAContentLength' \
  '    // Beyond 64 bits, so past any body cap.
    return over(p, GHTTP_LIMIT_PART_BODY, GHTTP_LIMIT_MAX_BODY_BYTES);' \
  '    // Beyond 64 bits, so past any body cap.
    return over(p, GHTTP_LIMIT_PART_FIELD_SECTION, GHTTP_LIMIT_MAX_BODY_BYTES);'

plant limit-chunk-cap-checked-before-the-body-cap src/http/parser.c testLimits \
  'LimitPart.AContentLengthAChunkAndACloseDelimitedBodyAreTheBody_Rfc9110_15_5_14' \
  '  if (size > p->limits.max_body_bytes - p->body_total) {' \
  '  if (size > p->limits.max_chunk_size) {
    return over(p, GHTTP_LIMIT_PART_CHUNK_SIZE, GHTTP_LIMIT_MAX_CHUNK_SIZE);
  }
  if (size > p->limits.max_body_bytes - p->body_total) {'

plant limit-chunk-size-digits-reported-as-chunk-extension src/http/parser.c testLimits \
  'LimitPart.TheSizeOfAChunkIsTheChunkSize' \
  '    return over(p, p->sz == SZ_EXT ? GHTTP_LIMIT_PART_CHUNK_EXTENSION
                                   : GHTTP_LIMIT_PART_CHUNK_SIZE,' \
  '    return over(p, GHTTP_LIMIT_PART_CHUNK_EXTENSION,'

plant limit-field-and-trailer-counts-swapped src/http/parser.c testLimits \
  'LimitPart.AFieldLineTheCountAndTheFinalEmptyLineAreTheFieldSection_Rfc9110_5_4' \
  '        return over(p, trailer ? GHTTP_LIMIT_PART_TRAILER_SECTION
                               : GHTTP_LIMIT_PART_FIELD_SECTION, count_cap);' \
  '        return over(p, trailer ? GHTTP_LIMIT_PART_FIELD_SECTION
                               : GHTTP_LIMIT_PART_TRAILER_SECTION, count_cap);'

plant limit-status-line-read-as-a-request-line src/http/parser.c testLimits \
  'LimitPart.TheVersionEmptyLinesBeforeAndAStatusLineAreTheStartLine' \
  '  if (p->kind == GHTTP_PARSE_RESPONSE
      || (c->line_len == 0' \
  '  if ((c->line_len == 0'

plant limit-empty-lines-before-a-request-read-as-the-method src/http/parser.c testLimits \
  'LimitPart.TheVersionEmptyLinesBeforeAndAStatusLineAreTheStartLine' \
  '      || (c->line_len == 0 && (b == '"'"'\r'"'"' || b == '"'"'\n'"'"' || c->prev_cr))) {' \
  '      ) {'

# Every GHTTP_ERR_LIMIT is made by over(), which records where; a bare one
# that bypasses it must not pass as a limit (feed() makes it an internal
# error, and the test runner checks part and cap on every outcome).
plant limit-returned-without-a-part src/http/parser.c testLimits \
  'LimitPart.ALongTargetIsTheTarget_Rfc9112_3' \
  '      return over(p, collect_part(p, trailer, b), GHTTP_LIMIT_MAX_LINE_LENGTH);' \
  '      return GHTTP_ERR_LIMIT;'

# A size too large for 64 bits is the body's in a chunk as in a Content-Length.
plant limit-chunk-size-beyond-64-bits-reported-as-chunk-size src/http/parser.c testLimits \
  'LimitPart.ASizeBeyond64BitsIsTheBodyInAChunkAndInAContentLength' \
  '          return over(p, GHTTP_LIMIT_PART_BODY, GHTTP_LIMIT_MAX_BODY_BYTES);
        }
        p->chunk_size = (p->chunk_size << 4) | (uint64_t)d;' \
  '          return over(p, GHTTP_LIMIT_PART_CHUNK_SIZE, GHTTP_LIMIT_MAX_CHUNK_SIZE);
        }
        p->chunk_size = (p->chunk_size << 4) | (uint64_t)d;'

# Content-Length members compared by value: an overflowing member reads as 0,
# so "0, 2^64" passes as agreeing and is reported as a limit, not corrupt.
plant content-length-disagreement-hidden-by-overflow src/http/util.c testLimits \
  'ContentLength.MembersThatDisagreeAreCorruptEvenWhenOneOverflows_Rfc9110_8_6' \
  '        if (have_cl && (en != cl_len || memcmp(es, cl_digits, en) != 0)) {' \
  '        if (have_cl && v != cl && cl_digits != NULL && cl_len != (size_t)-1) {'

# An overflowing Content-Length refused where it frames no body.
plant bodyless-content-length-overflow-refused src/http/parser.c testLimits \
  'ContentLength.ALengthThatFramesNoBodyIsNotALimit_Rfc9112_6_3' \
  '  if (bodyless) {
    // RFC 9112 section 6.3: the head ends' \
  '  if (length_overflow) {
    return over(p, GHTTP_LIMIT_PART_BODY, GHTTP_LIMIT_MAX_BODY_BYTES);
  }
  if (bodyless) {
    // RFC 9112 section 6.3: the head ends'

# A request line that begins with SP read as an empty method and a target.
plant limit-leading-space-reported-as-target src/http/parser.c testLimits \
  'LimitPart.TheFirstSpEndsTheMethodAndALineBeginningWithSpIsTheStartLine' \
  '        c->element = column == 0 ? RL_NO_METHOD : RL_TARGET_EMPTY;' \
  '        c->element = column == (size_t)-1 ? RL_NO_METHOD : RL_TARGET_EMPTY;'

# A second SP before any target byte read as ending the target.
plant limit-target-after-two-spaces-reported-as-start-line src/http/parser.c testLimits \
  'LimitPart.TheFirstSpEndsTheMethodAndALineBeginningWithSpIsTheStartLine' \
  '      if (b != '"'"' '"'"') {
        c->element = RL_TARGET;
      }' \
  '      c->element = b != '"'"' '"'"' ? RL_TARGET : RL_REST;'

plant split-dependent-crlf src/http/parser.c testSplit \
  'Split.EveryTwoWaySplitGivesTheSameResultAsTheWholeMessage' \
  '  Collector * c = &p->col;
  bool trailer = (p->state == ST_TRAILERS);' \
  '  Collector * c = &p->col;
  c->prev_cr = false; // forgets a CR that ended the previous piece
  bool trailer = (p->state == ST_TRAILERS);'

# HTTP/2 (story 3b). Each defect is the one the spec names.
# A request over the header limits is handed on to be answered 431, and not
# reset by the codec, and is not counted by it.
plant h2-oversize-reset-by-codec src/http/h2conn.c testH2conn \
  'H2HeaderLimits.AnOversizeRequestIsOpenedToBeAnsweredAndTheNextOneUsesWhatItInserted' \
  '      // kept, and the caller answers it.
' \
  '      // kept, and the caller answers it.
      return stream_error(c, id, GHTTP_H2_ENHANCE_YOUR_CALM, HOW_SENT_RST);
'

plant h2-oversize-counted-by-codec src/http/h2conn.c testH2conn \
  'H2HeaderLimits.AnOversizeRequestIsCountedByWhoAnswersIt' \
  '      // kept, and the caller answers it.
' \
  '      // kept, and the caller answers it.
      if (count_provoked(c) != GHTTP_OK) {
        return GHTTP_ERR_LIMIT;
      }
'

plant h2-oversize-leaves-earlier-request src/http/h2conn.c testH2conn \
  'H2HeaderLimits.AnOversizeRequestLeavesNothingOfAnEarlierOneReadable' \
  '      c->req_withheld = true;
' \
  '      c->req_withheld = false;
'

plant h2-flow-control-off-by-one src/http/h2conn.c testH2conn \
  'H2FlowReceive.DataBeyondTheConnectionWindowIsAConnectionError' \
  '  if ((int64_t)len > c->recv_window) {
    return conn_fail(c, GHTTP_H2_FLOW_CONTROL_ERROR,
        "DATA exceeds the connection window", GHTTP_ERR_CORRUPT);' \
  '  if ((int64_t)len > c->recv_window + 1) {
    return conn_fail(c, GHTTP_H2_FLOW_CONTROL_ERROR,
        "DATA exceeds the connection window", GHTTP_ERR_CORRUPT);'

plant h2-send-window-off-by-one src/http/h2conn.c testH2conn \
  'H2FlowSend.DataIsHeldBackAtTheWindowAndResumesOnWindowUpdate_Section6_9' \
  '  return w > 0 ? (size_t)w : 0;
}

size_t ghttp_h2_conn_send_window' \
  '  return w > 0 ? (size_t)w + 1 : 0;
}

size_t ghttp_h2_conn_send_window'

plant h2-unbounded-continuation src/http/h2conn.c testH2conn \
  'H2HeaderBlock.AContinuationFloodStopsAtTheLimitPlusOne_Cve2024_27316Class' \
  '  if (++c->hb_frames - 1 > c->limits.max_continuation_frames) {' \
  '  if (++c->hb_frames - 1 > c->limits.max_continuation_frames && 0) {'

plant h2-control-in-value-kept src/http/h2msg.c testH2conn \
  'H2Server.AControlCharacterInAFieldValueIsMalformed_Section8_2_1' \
  '    if ((c < 0x20 && c != '"'"'\t'"'"') || c == 0x7f) {' \
  '    if (c == 0 || c == 10 || c == 13) {'

plant h2-host-port-not-normalized src/http/h2msg.c testH2conn \
  'H2Server.AHostIsComparedAfterSchemeBasedNormalization_Section8_3_1' \
  '  int fallback = default_port(scheme, scheme_len);' \
  '  int fallback = -1;
  (void)scheme;
  (void)scheme_len;'

plant h2-host-differs-from-authority src/http/h2msg.c testH2conn \
  'H2Server.AHostFieldThatDiffersFromAuthorityIsMalformed_Section8_3_1 @ h2-host-differs-from-authority' \
  '      if (!same_authority(ps.scheme, ps.scheme_len, ps.authority,
              ps.authority_len, hf.value, hf.value_len)) {
        return GHTTP_ERR_CORRUPT;' \
  '      if (0 && !same_authority(ps.scheme, ps.scheme_len, ps.authority,
              ps.authority_len, hf.value, hf.value_len)) {
        return GHTTP_ERR_CORRUPT;'

plant h2-priority-update-unchecked src/http/h2conn.c testH2conn \
  'H2Priority.APriorityUpdateThatBreaksARuleEndsTheConnection_Rfc9218_7_1' \
  '        GHTTP_Result checked = check_priority_update(c, f);' \
  '        GHTTP_Result checked = GHTTP_OK;
        (void)check_priority_update;'

plant h2-failed-connection-counts src/http/h2conn.c testH2conn \
  'H2Refusals.AFailedConnectionCountsNoMore' \
  '  if (c->failed != GHTTP_OK) {
    return c->failed;
  }
  return count_provoked(c);' \
  '  return count_provoked(c);'

plant h2-refusals-past-the-output-bound src/http/h2conn.c testH2conn \
  'H2Refusals.RefusalsNeverDrainedPastTheOutputBoundFailTheConnection' \
  '  return r == GHTTP_OK ? check_output(c) : r;
}

GHTTP_Result ghttp_h2_conn_count_refusal' \
  '  return r;
}

GHTTP_Result ghttp_h2_conn_count_refusal'

# The mark of a secret (RFC 7541 section 6.2.3), at each place that copies a field.
plant hpack-mark-not-sent src/http/hpack.c testHpack \
  'HpackEncoder.AMarkedFieldIsNeverIndexedAndArrivesMarked' \
  'ghttp_headers_is_sensitive(headers, i) ? GHTTP_HPACK_INDEX_NEVER
                                                 : GHTTP_HPACK_INDEX_SAFE' \
  'GHTTP_HPACK_INDEX_SAFE'

plant hpack-mark-not-read src/http/hpack.c testHpack \
  'HpackEncoder.AMarkedFieldIsNeverIndexedAndArrivesMarked' \
  'never = (b & 0x10) != 0;' \
  'never = false;'

plant h2-mark-lost-in-sending src/http/h2msg.c testH2conn \
  'H2Fields.AMarkGoesWithTheFieldInEveryMessage' \
  'list, name, f->name_len, f->value, f->value_len, sensitive);' \
  'list, name, f->name_len, f->value, f->value_len, sensitive && name == NULL);'

plant h2-mark-lost-in-receiving src/http/h2msg.c testH2conn \
  'H2Fields.AMarkGoesWithTheFieldInEveryMessage' \
  'f.value_len,
        ghttp_headers_is_sensitive(list, i));' \
  'f.value_len,
        false);'

plant h2-mark-lost-in-joining src/http/h2msg.c testH2conn \
  'H2Fields.AMarkGoesWithTheFieldInEveryMessage' \
  'sensitive = sensitive || ghttp_headers_is_sensitive(list, j);' \
  'sensitive = false;'

plant headers-mark-outlives-clear src/http/headers.c testHeaders \
  'Headers.AMarkIsOneFieldsAndGoesWithIt' \
  '  ref->sensitive = false;
' \
  ''

plant hpack-list-limit-exclusive src/http/hpack.c testHpack \
  'HpackLimits.TheHeaderListSizeIsCappedInTheUnitsOfRfc9113Section6_5_2' \
  'cost > d->limits.max_header_list_bytes
          || list_bytes' \
  'cost >= d->limits.max_header_list_bytes
          || list_bytes'

# The record of the streams (section 5.1). A stream that ends and stays counted
# takes a place under the limit for as long as the connection lives.
plant h2-reset-stream-still-counted src/http/h2conn.c testH2streams \
  'H2StreamCount.EveryWayAStreamEndsMakesRoomForExactlyOneMore_Section5_1_2' \
  '  c->nstreams--;
  if (place != c->nstreams) {' \
  '  c->nstreams -= how == HOW_RECV_RST ? 0u : 1u;
  if (place != c->nstreams && how != HOW_RECV_RST) {'

plant h2-moved-stream-not-found-again src/http/h2conn.c testH2streams \
  'H2StreamCount.ServersDrivenAtRandomAgreeWithAModelAndWithTheWalk' \
  '    known_find(c, c->streams[place].id)->ref = place;' \
  '    (void)known_find(c, c->streams[place].id);'

plant h2-swept-identifiers-still-counted src/http/h2conn.c testH2streams \
  'H2StreamCount.ServersDrivenAtRandomAgreeWithAModelAndWithTheWalk' \
  '    c->n_forgotten = 0;
    return GHTTP_OK;' \
  '    return GHTTP_OK;'

plant h2-goaway-leaves-a-stream-open src/http/h2conn.c testH2streams \
  'H2StreamCount.ClientsDrivenAtRandomAgreeWithAModelAndWithTheWalk' \
  '    for (size_t i = known_index(c, f->last_stream_id + 1u); i < end; i++) {' \
  '    for (size_t i = known_index(c, f->last_stream_id + 1u); i + 1 < end; i++) {'

plant h2-largest-window-kept-from-an-earlier-frame src/http/h2conn.c testH2streams \
  'H2StreamWindows.ARaisedInitialWindowIsHeldToTheLargestWindowThereIsNow_Section6_9_2' \
  '  c->send_top_known = false;' \
  '  (void)0;'

# A block for a stream that the application ended while the block was arriving:
# an error that the connection does not record leaves it going, with no GOAWAY.
plant h2-block-for-an-ended-stream-unrecorded src/http/h2conn.c testH2conn \
  'H2Streams.ABlockWhoseStreamAServerEndsBeforeItsLastFrameIsForAClosedStream_Section5_1 @ h2 block for a stream a server ended' \
  '    return conn_fail(c, GHTTP_H2_STREAM_CLOSED, "HEADERS on a closed stream",
        GHTTP_ERR_CORRUPT);' \
  '    return GHTTP_ERR_INTERNAL;'

plant h2-identifiers-never-swept src/http/h2conn.c testH2streams \
  'H2StreamCost.WhatAConnectionHoldsDoesNotGrowWithTheStreamsItHasHad @ h2 identifiers kept' \
  '  if (c->n_forgotten > c->cap_known / 4) {' \
  '  if (false && c->n_forgotten > c->cap_known / 4) {'

# What a frame costs: a walk over the open streams, and one over the closed.
plant h2-streams-read-for-each-setting src/http/h2conn.c testH2streams \
  'H2StreamCost.ASettingNamedAgainInAFrameDoesNotReadTheStreamsAgain @ h2 setting named again' \
  '    c->send_top_known = true;' \
  '    c->send_top_known = false;'

plant h2-repeated-goaway-reads-the-ended-streams src/http/h2conn.c testH2streams \
  'H2StreamCost.ARepeatedGoawayDoesNotReadTheStreamsTheFirstOneEnded @ h2 goaway repeated' \
  '  size_t end = c->goaway_received
      ? known_index(c, c->goaway_received_last + 1u) : c->n_known;' \
  '  size_t end = c->n_known;'

plant h2-open-walks-the-streams src/http/h2conn.c testH2streams \
  'H2StreamCost.AFrameCostsNoMoreForTheOtherStreamsThereAre @ h2 stream opened' \
  '    if (c->nstreams >= c->limits.max_concurrent_streams' \
  '    volatile uint32_t walked = 0;
    for (size_t i = 0; i < c->nstreams; i++) {
      walked += c->streams[i].id & 1u;
    }
    if (walked >= c->limits.max_concurrent_streams'

plant h2-late-frame-walks-the-closed-streams src/http/h2conn.c testH2streams \
  'H2StreamCost.AFrameCostsNoMoreForTheOtherStreamsThereAre @ h2 frame on a closed stream' \
  '  const Known * k = known_find(c, id);
  if (!k ||' \
  '  volatile uint32_t walked = 0;
  for (size_t i = 0; i < c->closed_count; i++) {
    walked += c->closed[i] & 1u;
  }
  (void)walked;
  const Known * k = known_find(c, id);
  if (!k ||'

plant hpack-table-size-not-enforced src/http/hpack.c testHpack \
  'HpackDecoder.AnUpdateAboveTheAdvertisedMaximumIsACompressionError' \
  '      if (v > d->cap) {
        return GHTTP_ERR_CORRUPT;
      }
      table_set_max(&d->table, v);' \
  '      table_set_max(&d->table, v);'

plant h2-stream-state-skip src/http/h2conn.c testH2conn \
  'H2Streams.FramesOnAnIdleStreamAreAProtocolError_Section5_1' \
  '    case SS_IDLE:
      return proto(c, "DATA on an idle stream");' \
  '    case SS_IDLE:
      return GHTTP_OK;'

plant h2-rapid-reset-not-counted src/http/h2conn.c testH2conn \
  'H2Abuse.RapidResetStopsAtTheLimitPlusOne_Cve2023_44487' \
  '      GHTTP_Result counted = count_provoked(c);
      return counted != GHTTP_OK ? counted : on_rst(c, f);' \
  '      return on_rst(c, f);'

plant h2-own-resets-not-counted src/http/h2conn.c testH2conn \
  'H2Abuse.ResetsThisEndpointSendsBecauseOfThePeerCountTowardRapidReset' \
  '  if (counted) {
    r = count_provoked(c);' \
  '  if (counted && 0) {
    r = count_provoked(c);'

plant h2-goaway-names-an-unaccepted-block src/http/h2conn.c testH2conn \
  'H2Goaway.ABlockThatWasNeverAcceptedIsNotNamedByTheGoaway_Section6_8' \
  '      c->highest_peer_id = id;  // opening it closes every lower idle stream' \
  '      c->highest_peer_id = id;
      c->last_peer_id = id;  // PLANTED: the GOAWAY id follows the block, not its acceptance'

plant h2-closed-ring-forgets-as-error src/http/h2conn.c testH2conn \
  'H2Streams.ALateFrameOnAStreamTheRingHasForgottenIsDiscardedNotAProtocolError' \
  '  return id <= c->closed_evicted_max;' \
  '  return c && 0 && id <= c->closed_evicted_max;'

plant h2-reset-in-block-not-discarded src/http/h2conn.c testH2conn \
  'H2Streams.ResettingAStreamBetweenItsHeadersAndItsContinuationKeepsHpackInStep' \
  '    c->hb_kind = KIND_DISCARD;  // its block is still arriving: decode it, drop it' \
  '    (void)0;  // its block is still arriving: decode it, drop it'

# A header section over the list or field-count bound (RFC 9113 section
# 10.5.1): the block is decoded to its end, the table kept, nothing dropped is
# held, and it costs the peer from the reset budget.
plant h2-oversize-block-stops-the-decoder src/http/hpack.c testH2conn \
  'H2HeaderLimits.AnOversizeRequestIsOpenedToBeAnsweredAndTheNextOneUsesWhatItInserted' \
  '    if (d->excess == GHTTP_HPACK_EXCESS_NONE) {
      cookies += cookie ? 1u : 0u;' \
  '    if (d->excess != GHTTP_HPACK_EXCESS_NONE) {
      return GHTTP_OK;  // PLANTED: stop at the bound
    }
    if (d->excess == GHTTP_HPACK_EXCESS_NONE) {
      cookies += cookie ? 1u : 0u;'

plant h2-dropped-fields-still-copied src/http/hpack.c testH2conn \
  'H2HeaderLimits.AHpackBombIsAStreamErrorAndHoldsNoMoreThanTheLimits' \
  '    if (d->excess == GHTTP_HPACK_EXCESS_NONE) {
      cookies += cookie ? 1u : 0u;' \
  '    if (d->excess == GHTTP_HPACK_EXCESS_NONE || out) {
      cookies += cookie ? 1u : 0u;'

plant hpack-insertion-skipped-while-dropping src/http/hpack.c testH2conn \
  'H2HeaderLimits.AnOversizeRequestIsOpenedToBeAnsweredAndTheNextOneUsesWhatItInserted' \
  '    if (add) {
      r = table_add(' \
  '    if (add && d->excess == GHTTP_HPACK_EXCESS_NONE) {
      r = table_add('

plant h2-oversize-discarded-block-not-counted src/http/h2conn.c testH2conn \
  'H2HeaderLimits.AnOversizeBlockOnAStreamWeResetIsDecodedDroppedAndCounted' \
  '    return over ? count_provoked(c) : GHTTP_OK;' \
  '    return GHTTP_OK;'

plant h2-oversize-block-above-goaway-not-counted src/http/h2conn.c testH2conn \
  'H2HeaderLimits.AnOversizeBlockAboveTheGoawayIsRefusedAndStillCounted' \
  '          c, id, GHTTP_H2_REFUSED_STREAM, HOW_SENT_RST, over);' \
  '          c, id, GHTTP_H2_REFUSED_STREAM, HOW_SENT_RST, false);'

# Cookie crumbs (RFC 9113 section 8.2.3) have their own count, so that a jar of
# cookies is served and is still bounded.
plant hpack-cookie-crumbs-uncounted src/http/hpack.c testH2conn \
  'H2HeaderLimits.CookieCrumbsAreCountedApartFromTheOtherFields_Rfc9113Section8_2_3' \
  '      if (cookie && cookies >= d->limits.max_cookie_fields) {' \
  '      if (cookie && cookies >= d->limits.max_cookie_fields && 0) {'

# A header block is pending from its first frame's first octets, not only once
# that frame is whole.
plant h2-partial-headers-not-a-pending-block src/http/h2conn.c testH2conn \
  'H2Pending.AHeaderBlockIsPendingFromTheFirstOctetOfItsHeadersFrame_Rfc9113Section4_3' \
  '    out->type = out->frame_type == GHTTP_H2_HEADERS
        ? GHTTP_H2_PENDING_HEADER_BLOCK : GHTTP_H2_PENDING_FRAME;' \
  '    out->type = GHTTP_H2_PENDING_FRAME;  // PLANTED: a block only once a frame of it is whole'

# A reset or a refusal the application makes because of the peer is counted
# with the peer's own resets (CVE-2025-8671).
plant h2-refusals-not-counted src/http/h2conn.c testH2conn \
  'H2Refusals.TwoHundredPassInAnIntervalAndTheNextFailsTheConnection_Cve2025_8671' \
  '  if (r == GHTTP_OK) {
    r = count_provoked(c);
  }' \
  '  if (r == GHTTP_OK) {
    r = GHTTP_OK;  // PLANTED: not counted
  }'

plant h2-no-rfc7540-priorities-value-two-accepted src/http/h2conn.c testH2conn \
  'H2Priorities.APeersValueIsZeroOrOneAndAnythingElseIsAProtocolError_Rfc9218Section2_1' \
  '        return proto(c, "SETTINGS_NO_RFC7540_PRIORITIES is neither 0 nor 1");' \
  '        (void)0;  // PLANTED: any value is taken'

plant h2-no-rfc7540-priorities-not-sent src/http/h2conn.c testH2conn \
  'H2Priorities.AServerSaysInItsFirstSettingsThatItIgnoresRfc7540Priorities_Rfc9218Section2_1' \
  '    if (c->local.no_rfc7540_priorities) {' \
  '    if (c->local.no_rfc7540_priorities && 0) {'

# WebSocket (story 3c). The four the spec names, and the rest of the checks that
# a frame codec is judged by: each is one condition removed or one constant
# changed, and each is caught by the test written for the rule it breaks.
plant ws-unmasked-client-frame-accepted src/http/ws_conn.c testWs_conn \
  'WsConn.AServerRefusesAnUnmaskedClientFrameWith1002' \
  '  if (c->role == GHTTP_WS_SERVER && !fh->masked) {' \
  '  if (c->role == GHTTP_WS_SERVER && !fh->masked && 0) {'

plant ws-utf8-not-carried-across-fragments src/http/ws_conn.c testWs_conn \
  'WsAutobahn.Case6_2_ValidUtf8SplitAtEveryOctetOfTheMessageIsDeliveredWhole' \
  '  c->msg_frames++;
  if (c->msg_compressed) {' \
  '  ghttp_ws_utf8_init(&c->utf8);  // PLANTED: the validator starts afresh at every frame
  c->msg_frames++;
  if (c->msg_compressed) {'

plant ws-utf8-not-carried-across-feeds src/http/ws_frame.c testWs_frame \
  'WsUtf8.ACodePointMayBeCutAnywhereAndTheAnswerIsTheSame' \
  '  v->need = need;' \
  '  v->need = 0;  // PLANTED: a code point cut by the end of a piece is forgotten'

plant ws-control-frame-fragmentation-allowed src/http/ws_frame.c testWs_conn \
  'WsAutobahn.Case5_1And5_2_AFragmentedControlFrameClosesWith1002' \
  '  if (ghttp_ws_opcode_is_control(opcode) && !fin) {
    return GHTTP_ERR_CORRUPT;  // section 5.5: control frames must not be fragmented
  }' \
  '  if (ghttp_ws_opcode_is_control(opcode) && !fin && 0) {
    return GHTTP_ERR_CORRUPT;
  }'

plant ws-nonminimal-length-allowed src/http/ws_frame.c testWs_frame \
  'WsFrameHeader.ALengthNotInItsShortestEncodingIsRefused' \
  '    if (plen < 126) {
      return GHTTP_ERR_CORRUPT;  // section 5.2: the minimal encoding
    }' \
  '    if (plen < 126 && 0) {
      return GHTTP_ERR_CORRUPT;
    }'

plant ws-reserved-bit-without-extension-allowed src/http/ws_conn.c testWs_conn \
  'WsAutobahn.Case3_1To3_7_AReservedBitOnAnyFrameClosesWith1002' \
  '  if (bits & ~allowed) {' \
  '  if ((bits & ~allowed) && 0) {'

plant ws-close-code-1005-allowed src/http/ws_frame.c testWs_frame \
  'WsCloseCode.TheCodesThatMayBeOnTheWireAreExactlyThoseTheRfcAndTheRegistryAllow' \
  '  if (code >= 1007 && code <= 1014) {' \
  '  if (code >= 1005 && code <= 1014) {'

plant ws-fragment-flood-unbounded src/http/ws_conn.c testWs_conn \
  'WsLimitsConn.AFragmentFloodIsStoppedAtTheLimitNotOneFragmentLater' \
  '  if (frames >= c->limits.max_fragments) {' \
  '  if (frames >= c->limits.max_fragments && 0) {'

plant ws-message-limit-off-by-one src/http/ws_conn.c testWs_conn \
  'WsLimitsConn.AMessageOverTheMessageLimitIsRefusedBeforeItsLastFrameArrives' \
  '    if (fh->payload_len > cap - (have < cap ? have : cap)) {' \
  '    if (fh->payload_len > cap + 1 - (have < cap ? have : cap)) {'

plant ws-control-flood-unbounded src/http/ws_conn.c testWs_conn \
  'WsLimitsConn.ControlFramesPerIntervalAreCountedAndTheIntervalRenews' \
  '    if (++c->ctl_count > c->limits.max_control_per_interval) {' \
  '    if (++c->ctl_count > c->limits.max_control_per_interval && 0) {'

plant ws-alloc-by-header src/http/ws_conn.c testWs_memory \
  'WsMemory.AHeaderThatDeclaresALotHoldsNothingNearIt @ ws-alloc-by-header' \
  '  c->msg_frames++;
  if (c->msg_compressed) {' \
  '  c->msg_frames++;
  {  // PLANTED: room sized from the length the header declares
    void * hold = NULL;
    size_t hold_cap = 0;
    if (ghttp_reserve(c->allocator, &hold, &hold_cap, (size_t)fh->payload_len, 1, 256) == GHTTP_OK) {
      gcu_allocator_free(c->allocator, hold);
    }
  }
  if (c->msg_compressed) {'

plant ws-message-storage-kept src/http/ws_conn.c testWs_memory \
  'WsMemory.ADeliveredMessagesStorageIsGivenBackWhenTheNextFeedBegins @ ws-message-storage-kept' \
  '    ghttp_buffer_trim(c->msg, IDLE_KEEP);' \
  '    // PLANTED: the delivered message keeps its storage'

plant ws-output-storage-kept src/http/ws_conn.c testWs_memory \
  'WsMemory.TheOutputQueueGivesBackWhatALargeSendNeededOnceItIsWritten @ ws-output-storage-kept' \
  '    ghttp_buffer_trim(c->out, IDLE_KEEP);' \
  '    // PLANTED: the output queue keeps its storage'

plant ws-staging-storage-kept src/http/ws_conn.c testWs_memory \
  'WsMemory.TheCompressorsStagingStorageIsGivenBackAfterALargeSend @ ws-staging-storage-kept' \
  '  ghttp_buffer_trim(c->scratch, IDLE_KEEP);' \
  '  // PLANTED: the staging buffer keeps its storage'

plant ws-in-frame-header src/http/ws_conn.c testWs_conn \
  'WsConnInFrame.IsTrueExactlyBetweenTheFirstAndLastOctetsOfAFrameAtEveryCut @ ws-in-frame-header' \
  '  return c->hdr_have > 0
      || (c->in_state == IN_PAYLOAD && c->payload_done < c->fh.payload_len);' \
  '  return (c->in_state == IN_PAYLOAD && c->payload_done < c->fh.payload_len);'

plant ws-in-frame-after-failure src/http/ws_conn.c testWs_conn \
  'WsConnInFrame.IsFalseOnceTheConnectionHasFailedAndForANullConnection @ ws-in-frame-after-failure' \
  '  if (!c || c->failed != GHTTP_OK) {
    return 0;
  }
  // A header is read an octet' \
  '  if (!c) {
    return 0;
  }
  // A header is read an octet'

plant ws-deflate-kept src/http/ws_deflate.c testWs_memory \
  'WsMemoryDeflate.AConnectionThatAgreedNoContextTakeoverHoldsNoCompressionStateBetweenMessages @ ws-deflate-kept' \
  '    gcomp_encoder_destroy(d->enc);
    d->enc = NULL;
  }
  return r;' \
  '    r = from_gcomp(gcomp_encoder_reset(d->enc));
    return r == GHTTP_OK ? prime_encoder(d) : r;
  }
  return r;'

plant ws-inflate-state-kept src/http/ws_deflate.c testWs_memory \
  'WsMemoryDeflate.EachDirectionIsFreedByItsOwnAgreement @ ws-inflate-state-kept' \
  '    gcomp_decoder_destroy(d->dec);
    d->dec = NULL;
    return GHTTP_OK;' \
  '    return from_gcomp(gcomp_decoder_reset(d->dec));'

# Streaming delivery.
plant ws-part-splits-codepoint src/http/ws_conn.c testWs_stream \
  'WsStream.ATextPartEndsAtACharacterAndTheOctetsOfTheNextStayForIt @ ws-part-splits-codepoint' \
  '    while (k > 0 && (d[k] & 0xC0) == 0x80) {' \
  '    while (k > 0 && 0) {'

plant ws-part-larger-than-asked src/http/ws_conn.c testWs_stream \
  'WsStream.EveryPartButTheLastIsNonemptyAndNoneIsLargerThanAsked @ ws-part-larger-than-asked' \
  '  ev->data_len = k;
  ev->more = 1;' \
  '  ev->data_len = k + 1;
  ev->more = 1;'

plant ws-stream-total-from-buffer src/http/ws_conn.c testWs_stream \
  'WsStream.TheMessageLimitIsTheWholeMessagesAndNotAParts @ ws-stream-total-from-buffer' \
  '    uint64_t have = c->in_message ? c->msg_total : 0;' \
  '    uint64_t have = c->in_message ? ghttp_buffer_size(c->msg) : 0;'

plant ws-stream-compressed-unbounded src/http/ws_conn.c testWs_stream \
  'WsStream.ACompressedMessageThatInflatesHugelyIsHeldAPartAtATime @ ws-stream-compressed-unbounded' \
  'c->msg, c->stream_n ? (uint64_t)c->stream_n + 1 : 0,' \
  'c->msg, 0,'

plant ws-stream-pending-end-lost src/http/ws_conn.c testWs_stream \
  'WsStream.AFrameThatEndsExactlyWhereAPartDoesIsStillEnded @ ws-stream-pending-end-lost' \
  '  while (i < len || (c->in_state == IN_PAYLOAD && c->payload_done == c->fh.payload_len)) {' \
  '  while (i < len) {'

plant ws-stream-lent-clears-all src/http/ws_conn.c testWs_stream \
  'WsStream.ATextPartEndsAtACharacterAndTheOctetsOfTheNextStayForIt @ ws-stream-lent-clears-all' \
  '    ghttp_buffer_erase(c->msg, 0, c->lent_len);' \
  '    ghttp_buffer_clear(c->msg);'

plant ws-stream-midmessage-allowed src/http/ws_conn.c testWs_stream \
  'WsStream.ASizeOfOneToThreeIsRefusedAndSoIsOneChosenInTheMiddleOfAMessage @ ws-stream-midmessage-allowed' \
  'part_bytes > SIZE_MAX / 2 || c->in_message) {' \
  'part_bytes > SIZE_MAX / 2) {'

plant ws-stream-small-size-allowed src/http/ws_conn.c testWs_stream \
  'WsStream.ASizeOfOneToThreeIsRefusedAndSoIsOneChosenInTheMiddleOfAMessage @ ws-stream-small-size-allowed' \
  '(part_bytes != 0 && part_bytes < 4)' \
  '(0)'

plant ws-stream-fragments-every-part src/http/ws_conn.c testWs_stream \
  'WsStream.TheFramesAMessageArrivedInAreCountedOnTheLastPartOnly @ ws-stream-fragments-every-part' \
  '  ev->more = 1;
  ev->compressed' \
  '  ev->more = 1;
  ev->fragments = c->msg_frames;
  ev->compressed'

plant ws-stream-input-recounted src/http/ws_deflate.c testWs_stream \
  'WsStream.TheExpansionRatioIsTheSameWhenStreamingAsWhole @ ws-stream-input-recounted' \
  '  if (!d->resuming) {
    d->in_total += n;' \
  '  if (1) {
    d->in_total += n;'

plant ws-stream-in-frame-at-end src/http/ws_conn.c testWs_stream \
  'WsStream.TheCodecIsInAFrameUntilItsLastOctetHasBeenTaken @ ws-stream-in-frame-at-end' \
  '      || (c->in_state == IN_PAYLOAD && c->payload_done < c->fh.payload_len);' \
  '      || c->in_state == IN_PAYLOAD;'

plant ws-mask-offset-forgotten src/http/ws_conn.c testWs_split \
  'WsSplit.AValidStreamGivesTheSameAnswerCutAnywhereAtEitherRole' \
  '          ghttp_ws_mask(piece, k, c->fh.mask_key, c->payload_done);' \
  '          ghttp_ws_mask(piece, k, c->fh.mask_key, 0);  // PLANTED: each piece masked from key 0'

plant ws-accept-guid-wrong include/ghoti.io/http/ws_handshake.h testWs_handshake \
  'WsAccept.TheRfcExampleKeyGivesTheRfcExampleAccept' \
  '#define GHTTP_WS_GUID "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"' \
  '#define GHTTP_WS_GUID "258EAFA5-E914-47DA-95CA-C5AB0DC85B12"'

# A fragment that is not the last is left in the compressor.
plant ws-deflate-fragment-held src/http/ws_deflate.c testWs_deflate \
  'WsDeflate.AFragmentCarriesItsOwnDataAndStaysWithinTheQueuesBound @ deflate-fragment-held' \
    '  for (;;) {
    gcomp_buffer_t dst = {piece, PIECE, 0};
    gcomp_status_t s = gcomp_encoder_flush(' \
    '  while (fin) {
    gcomp_buffer_t dst = {piece, PIECE, 0};
    gcomp_status_t s = gcomp_encoder_flush('

plant ws-inflate-unbounded src/http/ws_deflate.c testWs_deflate \
  'WsDeflate.ABombIsStoppedAtTheMessageLimitBeforeItsOutputIsHeld' \
  '  return by_ratio < cap ? by_ratio : cap;' \
  '  return (by_ratio < cap ? by_ratio : cap) | UINT64_MAX;  // PLANTED: neither the message limit nor the ratio'

plant ws-expansion-ratio-off src/http/ws_deflate.c testWs_deflate \
  'WsDeflate.TheExpansionRatioStopsAMessageThatGrowsMoreThanItMayPerOctetOfInput' \
  '    by_ratio = d->max_ratio * d->in_total + RATIO_SLACK;' \
  '    by_ratio = UINT64_MAX;  // PLANTED: the ratio is never applied'

plant ws-deflate-trailer-not-stripped src/http/ws_deflate.c testWs_deflate \
  'WsDeflate.The_Hello_ExampleIsCompressedToTheRfcsOctetsAndTheirTrailerIsNotSent' \
  '  ghttp_buffer_truncate(out, total - sizeof(TRAILER));' \
  '  (void)total;  // PLANTED: the 0x00 0x00 0xff 0xff stays on the message'

plant ws-context-takeover-ignored src/http/ws_conn.c testWs_deflate \
  'WsDeflate.WithoutContextTakeoverEveryMessageIsTheSameOctets' \
  '      server ? p->server_no_context_takeover : p->client_no_context_takeover,
      server ? p->client_no_context_takeover : p->server_no_context_takeover,' \
  '      false,
      false,'

# The review round: the handshake's refusals, the negotiation's matching, the
# Close reply and the send side, each one condition removed.
plant ws-server-version-unchecked src/http/ws_handshake.c testWs_handshake \
  'WsServerHandshake.EachWayAHandshakeCanBeWrongIsRefusedWithItsStatus' \
  '  if (!(vn == 2 && memcmp(v, "13", 2) == 0)) {' \
  '  if (!(vn == 2 && memcmp(v, "13", 2) == 0) && 0) {'

plant ws-duplicate-key-accepted src/http/ws_handshake.c testWs_handshake \
  'WsServerHandshake.EachWayAHandshakeCanBeWrongIsRefusedWithItsStatus' \
  '  if (i == GHTTP_HEADERS_NPOS || count_fields(h, name) != 1) {' \
  '  if (i == GHTTP_HEADERS_NPOS) {'

plant ws-host-not-required src/http/ws_handshake.c testWs_handshake \
  'WsServerHandshake.EachWayAHandshakeCanBeWrongIsRefusedWithItsStatus' \
  '  if (!single_field(h, "host", &host, &host_len)) {' \
  '  if (!single_field(h, "host", &host, &host_len) && 0) {'

plant ws-h2-accept-processed src/http/ws_handshake.c testWs_h2 \
  'WsH2ClientHandshake.EachWayAResponseCanBeWrongIsRefused @ ws-h2-accept-ignored' \
  '  // send one all the same.
  if (!h2) {' \
  '  // send one all the same.
  if (h2 && count_fields(h, "sec-websocket-accept") != 0) {
    return reject(result, "");
  }
  if (!h2) {'

plant ws-offer-repeated-subprotocol src/http/ws_handshake.c testWs_handshake \
  'WsClientHandshake.OptionsThatCannotWorkAreInvalid @ ws-offer-repeated' \
  '    for (size_t j = 0; j < i; j++) {' \
  '    for (size_t j = i; j < i; j++) {'

plant ws-duplicate-protocol-accepted src/http/ws_handshake.c testWs_handshake \
  'WsServerHandshake.ARepeatedOrMalformedSubprotocolListIsRefused' \
  '    if (o->lens[i] == n && memcmp(o->names[i], t, n) == 0) {' \
  '    if (o->lens[i] == n && memcmp(o->names[i], t, n) == 0 && 0) {'

plant ws-duplicate-extension-chosen src/http/ws_handshake.c testWs_handshake \
  'WsExtensionNegotiation.AnExtensionOfferedTwiceIsChosenOnce' \
  '            && !name_chosen(ext_text, ext_len, reply.text, (size_t)(name_end - reply.text))' \
  '            && !(name_chosen(ext_text, ext_len, reply.text, (size_t)(name_end - reply.text)) && 0)'

plant ws-hook-reply-not-checked src/http/ws_handshake.c testWs_handshake \
  'WsExtensionNegotiation.AHookReplyThatIsNotOneExtensionIsAnErrorAndNeverReachesTheHeader' \
  '        if (!reply_text_valid(reply.text, &name_end)) {' \
  '        if (!reply_text_valid(reply.text, &name_end) && 0) {'

plant ws-client-accepts-wider-server-window src/http/ws_deflate.c testWs_handshake \
  'WsDeflateParams.ClientVerificationHoldsTheServerToTheOffer' \
  '      && (!s.smwb || s.smwb_value > offered->server_max_window_bits)) {' \
  '      && (!s.smwb || 0)) {'

plant ws-close-reply-without-the-code src/http/ws_conn.c testWs_conn \
  'WsAutobahn.Case7_7_AValidCloseCodeIsReportedAndEchoed' \
  '        c->ctl_len >= 2 ? 2 : 0, kp, true);' \
  '        0, kp, true);'

plant ws-close-reason-not-checked-as-utf8 src/http/ws_conn.c testWs_conn \
  'WsAutobahn.Case7_5_1_AReasonThatIsNotUtf8ClosesWith1007' \
  '    reason_len = c->ctl_len - 2;
    GHTTP_WsUtf8 v;
    ghttp_ws_utf8_init(&v);
    if (ghttp_ws_utf8_feed(&v, reason, reason_len) != GHTTP_OK
        || !ghttp_ws_utf8_complete(&v)) {' \
  '    reason_len = c->ctl_len - 2;
    GHTTP_WsUtf8 v;
    ghttp_ws_utf8_init(&v);
    if ((ghttp_ws_utf8_feed(&v, reason, reason_len) != GHTTP_OK
        || !ghttp_ws_utf8_complete(&v)) && 0) {'

plant ws-close-of-one-octet-accepted src/http/ws_conn.c testWs_conn \
  'WsAutobahn.Case7_3_2_ACloseWithAOneOctetBodyClosesWith1002' \
  '  if (c->ctl_len == 1) {' \
  '  if (c->ctl_len == 1 && 0) {'

plant ws-send-message-limit-ignored src/http/ws_conn.c testWs_conn \
  'WsLimitsConn.AMessageLargerThanTheMessageLimitCannotBeSent' \
  '  if (total > c->limits.max_message_bytes) {' \
  '  if (total > c->limits.max_message_bytes && 0) {'

plant ws-send-text-not-checked-for-utf8 src/http/ws_conn.c testWs_conn \
  'WsSend.ATextMessageThatIsNotUtf8IsRefusedWhereverItIsCut' \
  '        || (fin && !ghttp_ws_utf8_complete(&v))) {' \
  '        || (fin && !ghttp_ws_utf8_complete(&v) && 0)) {'

plant ws-send-queue-limit-ignored src/http/ws_conn.c testWs_deflate \
  'WsDeflate.ACompressedSendThatWouldOverfillTheQueueIsRefusedBeforeTheCompressorIsTouched' \
  '  if (len > room || extra > room - len) {' \
  '  if ((len > room || extra > room - len) && 0) {'

plant ws-pongs-not-coalesced src/http/ws_conn.c testWs_conn \
  'WsConn.PingsThatArriveBeforeTheLastPongIsWrittenAreAnsweredByOnePongOfTheLatest' \
  '        if (c->pong_pending) {
          ghttp_buffer_erase' \
  '        if (c->pong_pending && 0) {
          ghttp_buffer_erase'

plant ws-no-pong-after-own-close src/http/ws_conn.c testWs_conn \
  'WsConn.APingAfterThisEndsOwnCloseIsStillAnsweredUntilTheCloseIsReceived_Rfc6455_5_5_2 @ ws-no-pong-after-own-close' \
  '      if (!c->close_received) {
        uint8_t key[4];' \
  '      if (!c->close_sent) {
        uint8_t key[4];'

plant ws-close-not-forced src/http/ws_conn.c testWs_conn \
  'WsConn.ACloseIsQueuedWhateverTheQueueHolds_Rfc6455_5_5_1 @ ws-close-not-forced' \
  '    r = queue_frame(c, GHTTP_WS_OP_CLOSE, true, false, body, n, kp, true);' \
  '    r = queue_frame(c, GHTTP_WS_OP_CLOSE, true, false, body, n, kp, false);'

plant ws-426-no-upgrade src/http/ws_handshake.c testWs_handshake \
  'WsServerHandshake.EachWayARequestCanBeWrongIsRefusedWithItsStatus @ ws-426-no-upgrade' \
  '  if (r == GHTTP_OK && !h2 && mismatch) {
    r = ghttp_headers_add(h, "Upgrade", "websocket");' \
  '  if (r == GHTTP_OK && !h2 && mismatch && 0) {
    r = ghttp_headers_add(h, "Upgrade", "websocket");'

plant ws-h2-version-header src/http/ws_handshake.c testWs_h2 \
  'WsH2Handshake.EachWayARequestCanBeWrongIsRefusedWithItsStatus @ ws-h2-version-header' \
  '  if (r == GHTTP_OK && mismatch) {
    r = ghttp_headers_add(h, "Sec-WebSocket-Version", "13");' \
  '  if (r == GHTTP_OK && mismatch && !h2) {
    r = ghttp_headers_add(h, "Sec-WebSocket-Version", "13");'

plant ws-h2-key-refused src/http/ws_handshake.c testWs_h2 \
  'WsH2Handshake.ASecWebSocketKeyOverHttp2IsIgnoredAndNotAnswered_Rfc8441_5 @ ws-h2-key-refused' \
  '    // value is sent.
' \
  '    // value is sent.
    if (count_fields(h, "sec-websocket-key") != 0) {
      return refuse(response, result, 400, "Bad Request", "key");
    }
'

plant ws-subprotocol-server-order src/http/ws_handshake.c testWs_handshake \
  'WsServerHandshake.TheRfcExampleIsAcceptedWithTheRfcExampleAnswer @ ws-subprotocol-server-order' \
  '  for (size_t i = 0; i < options->subprotocol_count && !chosen; i++) {
    const char * want = options->subprotocols[i];' \
  '  for (size_t i = options->subprotocol_count; i-- > 0 && !chosen;) {
    const char * want = options->subprotocols[i];'

plant ws-truncated-block-delivered src/http/ws_deflate.c testWs_deflate \
  'WsDeflate.DataCutOffInsideABlockIsNotDeliveredAsAMessage' \
  '    if (dst.used != 0 || src.used != src.size) {' \
  '    if ((dst.used != 0 || src.used != src.size) && 0) {'

plant ws-zero-ratio-is-the-slack src/http/ws_deflate.c testWs_deflate \
  'WsDeflate.ARatioOfZeroIsNoRatioLimitAndTheMessageLimitStillApplies' \
  '  if (d->max_ratio == 0
      || d->in_total > (UINT64_MAX - RATIO_SLACK) / d->max_ratio) {
    by_ratio = UINT64_MAX;
  } else {
    by_ratio = d->max_ratio * d->in_total + RATIO_SLACK;
  }
  return by_ratio < cap ? by_ratio : cap;' \
  '  if (d->in_total > (UINT64_MAX - RATIO_SLACK) / (d->max_ratio ? d->max_ratio : 1)) {
    by_ratio = UINT64_MAX;
  } else {
    by_ratio = d->max_ratio * d->in_total + RATIO_SLACK;
  }
  return by_ratio < cap ? by_ratio : cap;'

plant ws-compressed-frame-without-slack src/http/ws_conn.c testWs_deflate \
  'WsDeflate.AnIncompressibleMessageOfTheMessageLimitFitsAFrameOfTheFrameLimit' \
  '  uint64_t frame_cap = frame_compressed ? wire_cap(c->limits.max_frame_payload)
                                        : c->limits.max_frame_payload;' \
  '  uint64_t frame_cap = c->limits.max_frame_payload + 0 * (uint64_t)frame_compressed;'

plant ws-window-bits-swapped src/http/ws_conn.c testWs_deflate \
  'WsDeflate.ASmallWindowLimitsWhatTheCompressorCanReachBackTo' \
  '      server ? p->server_max_window_bits : p->client_max_window_bits,' \
  '      server ? p->client_max_window_bits : p->server_max_window_bits,'

plant ws-bytes-after-close-not-refused src/http/ws_conn.c testWs_conn \
  'WsAutobahn.Case7_1_2To7_1_5_AnythingAfterTheCloseFailsTheConnectionWith1002' \
  '    if (len > 0) {
      return fail(c, GHTTP_ERR_CORRUPT, GHTTP_WS_CLOSE_PROTOCOL_ERROR,
          "data after a Close frame");' \
  '    if (len > 0 && 0) {
      return fail(c, GHTTP_ERR_CORRUPT, GHTTP_WS_CLOSE_PROTOCOL_ERROR,
          "data after a Close frame");'

# Extended CONNECT and WebSocket over HTTP/2 (story 3d). The four the spec
# names - the setting accepted from a client, a :protocol without the setting, a
# tunnel that ignores END_STREAM, a key accepted over HTTP/2 - and the rest of
# the rules RFC 8441 adds, each one condition removed.
plant h2-connect-setting-accepted-from-client src/http/h2conn.c testH2connect \
  'H2ConnectSetting.AClientThatSendsOneIsAProtocolError_Rfc8441_3' \
  '        if (v == 1) {
          return proto(c, "a client sent SETTINGS_ENABLE_CONNECT_PROTOCOL = 1");' \
  '        if (v == 7) {
          return proto(c, "a client sent SETTINGS_ENABLE_CONNECT_PROTOCOL = 1");'

plant h2-connect-setting-above-one-accepted src/http/h2conn.c testH2connect \
  'H2ConnectSetting.AValueAboveOneIsAProtocolError_Rfc8441_3' \
  '      if (v > 1) {
        return proto(c, "SETTINGS_ENABLE_CONNECT_PROTOCOL is neither 0 nor 1");' \
  '      if (v > 2) {
        return proto(c, "SETTINGS_ENABLE_CONNECT_PROTOCOL is neither 0 nor 1");'

plant h2-connect-setting-one-to-zero-accepted src/http/h2conn.c testH2connect \
  'H2ConnectSetting.ChangingItFromOneToZeroIsAProtocolError_Rfc8441_3' \
  '      if (v == 0 && c->peer.enable_connect_protocol == 1) {' \
  '      if (v == 0 && c->peer.enable_connect_protocol == 1 && 0) {'

plant h2-protocol-without-the-setting src/http/h2msg.c testH2connect \
  'H2ConnectRequest.WithoutTheSettingItIsMalformedAndTheConnectionStays_Rfc8441_4' \
  '    if (!allow_protocol || !info->connect' \
  '    if ((allow_protocol && 0) || !info->connect'

plant h2-protocol-on-any-method src/http/h2msg.c testH2connect \
  'H2ConnectRequest.EachMalformedFormIsAStreamErrorNotAConnectionError' \
  '    if (!allow_protocol || !info->connect
        || (ps.seen' \
  '    if (!allow_protocol
        || (ps.seen'

plant h2-protocol-without-authority-accepted src/http/h2msg.c testH2connect \
  'H2ConnectRequest.EachMalformedFormIsAStreamErrorNotAConnectionError' \
  '        || (ps.seen & (P_SCHEME | P_PATH | P_AUTHORITY))
            != (P_SCHEME | P_PATH | P_AUTHORITY)) {' \
  '        || (ps.seen & (P_SCHEME | P_PATH))
            != (P_SCHEME | P_PATH)) {'

plant h2-protocol-syntax-unchecked src/http/util.c testH2connect \
  'H2ConnectRequest.EachMalformedFormIsAStreamErrorNotAConnectionError' \
  '  if (!slash) {
    return ghttp_is_token(s, n);
  }' \
  '  if (!slash) {
    return n > 0;
  }'

plant h2-protocol-limit-off-by-one src/http/h2msg.c testH2connect \
  'H2ConnectRequest.AHugeProtocolIsStoppedAtItsLimit' \
  '    if (ps.protocol_len > max_protocol_bytes) {' \
  '    if (ps.protocol_len > max_protocol_bytes + 1) {'

plant h2-tunnel-ignores-end-stream src/http/h2conn.c testH2connect \
  'H2ConnectTunnel.EndStreamHalfClosesAndTheOtherSideMayKeepSending' \
  '  if (f->end_stream) {
    s->remote_ended = true;
  }
  GHTTP_Result r = GHTTP_OK;
  if (pad > 0) {' \
  '  if (f->end_stream && s->mode != GHTTP_H2_STREAM_TUNNEL) {
    s->remote_ended = true;
  }
  GHTTP_Result r = GHTTP_OK;
  if (pad > 0) {'

plant h2-tunnel-bound-by-the-body-limit src/http/h2conn.c testH2connect \
  'H2ConnectTunnel.TheBodyLimitDoesNotApplyToATunnel' \
  '  if (s->mode == GHTTP_H2_STREAM_MESSAGE) {
    bool bad = false;' \
  '  if (1) {
    bool bad = false;'

plant h2-client-sends-protocol-before-the-setting src/http/h2conn.c testH2connect \
  'H2ConnectClient.ARequestIsRefusedUntilTheServerHasEnabledIt' \
  '  if (ghttp_request_protocol(request) && c->peer.enable_connect_protocol != 1) {' \
  '  if (ghttp_request_protocol(request) && c->peer.enable_connect_protocol != 1 && 0) {'

plant ws-h2-status-101-accepted src/http/ws_handshake.c testWs_h2 \
  'WsH2ClientHandshake.EachWayAResponseCanBeWrongIsRefused' \
  '  if (ghttp_response_status(response) != (h2 ? 200 : 101)) {' \
  '  if (ghttp_response_status(response) != 101) {'

plant ws-h2-version-unchecked src/http/ws_handshake.c testWs_h2 \
  'WsH2Handshake.EachWayARequestCanBeWrongIsRefusedWithItsStatus' \
  '  if (!(vn == 2 && memcmp(v, "13", 2) == 0)) {' \
  '  if (!(vn == 2 && memcmp(v, "13", 2) == 0) && 0) {'

plant ws-h2-refusal-carries-connection src/http/ws_handshake.c testWs_h2 \
  'WsH2Handshake.EachWayARequestCanBeWrongIsRefusedWithItsStatus' \
  '  if (r == GHTTP_OK && !h2) {
    // A 426 names what to upgrade to (RFC 9110 section 15.5.22), and a sender
    // of Upgrade says so in Connection too (section 7.8).
    r = ghttp_headers_add(h, "Connection", mismatch ? "close, Upgrade" : "close");' \
  '  if (r == GHTTP_OK) {
    // A 426 names what to upgrade to (RFC 9110 section 15.5.22), and a sender
    // of Upgrade says so in Connection too (section 7.8).
    r = ghttp_headers_add(h, "Connection", mismatch ? "close, Upgrade" : "close");'

plant ws-h2-abrupt-end-not-1006 src/http/ws_h2.c testWs_h2 \
  'WsH2EndToEnd.AnEndStreamBeforeTheCloseIsAnAbnormalClosure1006' \
  '    s->state = GHTTP_WS_H2_ABNORMAL;
    s->code = 1006;
  } else {
    s->state = GHTTP_WS_H2_OPEN;' \
  '    s->state = GHTTP_WS_H2_CLOSED;
    s->code = 0;
  } else {
    s->state = GHTTP_WS_H2_OPEN;'

plant ws-h2-no-end-stream-after-close src/http/ws_h2.c testWs_h2 \
  'WsH2EndToEnd.TheClosingHandshakeEndsBothSidesCleanlyAndTheStreamsAreGone' \
  '  if (st == GHTTP_WS_STATE_CLOSED || st == GHTTP_WS_STATE_FAILED || a->remote_ended) {' \
  '  if (st == GHTTP_WS_STATE_FAILED || a->remote_ended) {'

plant ws-h2-reset-not-reported src/http/ws_h2.c testWs_h2 \
  'WsH2EndToEnd.AResetMidMessageIsAbnormalWithTheCodeReported' \
  'static void stream_gone(GHTTP_WsH2 * a, uint32_t code) {
  a->reset = true;' \
  'static void stream_gone(GHTTP_WsH2 * a, uint32_t code) {'

# Extended CONNECT, the review round: the branches and mappings a first pass of
# plants left unguarded.
plant h2-protocol-second-token-unchecked src/http/util.c testH2connect \
  'H2ConnectRequest.EachMalformedFormIsAStreamErrorNotAConnectionError' \
  '  return ghttp_is_token(s, first) && ghttp_is_token(slash + 1, n - first - 1);' \
  '  return ghttp_is_token(s, first);'

plant h2-client-may-enable-connect-protocol src/http/h2conn.c testH2connect \
  'H2ConnectSetting.AClientCannotEnableItAndTheLimitIsAFlag' \
  '  if (r == GHTTP_OK && role == GHTTP_H2_CLIENT && c->limits.enable_connect_protocol) {' \
  '  if (r == GHTTP_OK && role == GHTTP_H2_CLIENT && c->limits.enable_connect_protocol && 0) {'

plant h2-protocol-limit-maps-to-the-wrong-error src/http/h2conn.c testH2connect \
  'H2ConnectRequest.AHugeProtocolIsStoppedAtItsLimit' \
  '    if (r == GHTTP_ERR_LIMIT) {
      return stream_error(c, id, GHTTP_H2_ENHANCE_YOUR_CALM, HOW_SENT_RST);' \
  '    if (r == GHTTP_ERR_LIMIT) {
      return stream_error(c, id, GHTTP_H2_PROTOCOL_ERROR, HOW_SENT_RST);'

plant h2-refused-connect-stays-a-tunnel src/http/h2conn.c testH2connect \
  'H2ConnectTunnel.ARefusedConnectIsNotATunnelAtEitherEnd' \
  '    if (s->connect && (status < 200 || status > 299)) {' \
  '    if (s->connect && (status < 200 || status > 299) && 0) {'

plant h2-protocol-bytes-zero-accepted src/http/h2conn.c testH2connect \
  'H2ConnectLimits.TheNewLimitsAreValidatedLikeTheirNeighbours' \
  '      || (dst->enable_connect_protocol != 0 && dst->enable_connect_protocol != 1)
      || dst->max_protocol_bytes == 0 || dst->max_cookie_fields == 0) {' \
  '      || (dst->enable_connect_protocol != 0 && dst->enable_connect_protocol != 1)
      || dst->max_cookie_fields == 0) {'

plant h2-connect-flag-not-0-or-1-accepted src/http/h2conn.c testH2connect \
  'H2ConnectLimits.TheNewLimitsAreValidatedLikeTheirNeighbours' \
  '      || (dst->enable_connect_protocol != 0 && dst->enable_connect_protocol != 1)
      || dst->max_protocol_bytes == 0 || dst->max_cookie_fields == 0) {' \
  '      || dst->max_protocol_bytes == 0 || dst->max_cookie_fields == 0) {'

plant h2-request-line-keeps-the-protocol src/http/message.c testH2connect \
  'H2ConnectRequest.TheProtocolOfOneRequestIsNotTheNextOnesOnTheSameConnection' \
  '  // A new request line is a new request: it has no :protocol until one is set.
  gcu_allocator_free(r->allocator, r->protocol);
  r->protocol = NULL;' \
  '  // A new request line is a new request: it has no :protocol until one is set.'

plant h2-event-does-not-say-tunnel src/http/h2conn.c testH2connect \
  'H2ConnectRequest.TheEventSaysTunnelAndProtocol' \
  '    c->ev.tunnel = info.connect;' \
  '    c->ev.tunnel = 0;'

plant ws-h2-protocol-name-case-sensitive src/http/ws_handshake.c testWs_h2 \
  'WsH2Handshake.TheProtocolNameIsMatchedIgnoringCase' \
  '    if (!protocol || !ghttp_ieq(protocol, strlen(protocol), "websocket")) {' \
  '    if (!protocol || strcmp(protocol, "websocket") != 0) {'

plant ws-h2-is-request-case-sensitive src/http/ws_handshake.c testWs_h2 \
  'WsH2Handshake.TheProtocolNameIsMatchedIgnoringCase' \
  '      && ghttp_ieq(protocol, strlen(protocol), "websocket");' \
  '      && strcmp(protocol, "websocket") == 0;'

plant ws-h2-pump-ends-the-stream-over-held-data src/http/ws_h2.c testWs_h2 \
  'WsH2Adapter.HeldOutputIsSentBeforeTheStreamIsEndedWhenThePeerHalfClosed' \
  '    if (accepted < n) {
      return GHTTP_OK;  // held back by a window or the output limit; it stays queued
    }' \
  '    if (accepted < n) {
      break;  // PLANTED: on to the end of the stream with data still queued
    }'

plant ws-h2-end-stream-with-data-ignored src/http/ws_h2.c testWs_h2 \
  'WsH2Adapter.AnEndStreamThatCameWithDataTakesEffectOnlyWhenTheDataIsRead' \
  '        } else {
          a->pending_end = true;
        }' \
  '        } else {
          a->pending_end = false;
        }'

plant ws-h2-reset-after-close-undoes-it src/http/ws_h2.c testWs_h2 \
  'WsH2Adapter.AResetAfterTheClosingHandshakeCompletedLeavesItClosed' \
  '  if (st == GHTTP_WS_STATE_CLOSED) {
    // The closing handshake completed' \
  '  if (st == GHTTP_WS_STATE_CLOSED && !a->reset) {
    // The closing handshake completed'

plant ws-h2-connection-failure-not-reported src/http/ws_h2.c testWs_h2 \
  'WsH2Adapter.AConnectionErrorTheCallerReportsEndsTheWebSocketAndStopsTheOutput' \
  '  } else if (a->reset || a->conn_failed != GHTTP_OK) {' \
  '  } else if (a->reset) {'

plant ws-h2-pump-retries-an-ended-stream src/http/ws_h2.c testWs_h2 \
  'WsH2Adapter.AStreamTheApplicationEndedItselfIsNotAnError' \
  '    if (r == GHTTP_ERR_INVALID) {
      // The application ended or reset the stream itself' \
  '    if (r == GHTTP_ERR_INVALID && 0) {
      // The application ended or reset the stream itself'

plant ws-h2-settings-event-does-not-pump src/http/ws_h2.c testWs_h2 \
  'WsH2Adapter.ASettingsWindowGrowthAloneReleasesHeldOutputWithoutAnExplicitPump' \
  '      // A larger SETTINGS_INITIAL_WINDOW_SIZE opens the window of every stream.
      return ghttp_ws_h2_pump(a);' \
  '      // A larger SETTINGS_INITIAL_WINDOW_SIZE opens the window of every stream.
      return GHTTP_OK;'

plant ws-h2-goaway-below-the-stream-ignored src/http/ws_h2.c testWs_h2 \
  'WsH2Adapter.AGoawayBelowTheClientsStreamIsTheSameAndAboveItIsNot' \
  '      if (ghttp_h2_conn_role(a->h2) == GHTTP_H2_CLIENT && a->stream_id > ev->last_stream_id) {' \
  '      if (ghttp_h2_conn_role(a->h2) == GHTTP_H2_CLIENT && a->stream_id > ev->last_stream_id && 0) {'

plant ws-h2-create-ignores-the-role src/http/ws_h2.c testWs_h2 \
  'WsH2Adapter.CreateRefusesWhatIsNotAnActiveTunnelOfTheRightRoleWithItsHeadersSent' \
  '      || (ghttp_h2_conn_role(h2) == GHTTP_H2_CLIENT) != (role == GHTTP_WS_CLIENT)
' \
  '
'

plant ws-h2-create-ignores-unsent-headers src/http/ws_h2.c testWs_h2 \
  'WsH2Adapter.ACreateBeforeTheServerSentItsResponseIsRefused' \
  '      || !ghttp_h2_conn_stream_headers_sent(h2, stream_id)) {' \
  '      || 0) {'

plant ws-h2-second-data-event-accepted src/http/ws_h2.c testWs_h2 \
  'WsH2Adapter.ASecondDataEventBeforeNextIsRefusedAndTheFirstIsKept' \
  '      if (ghttp_buffer_size(a->pending) > 0 || a->pending_end) {' \
  '      if (0) {'

plant ws-h2-absolute-target-refused src/http/ws_handshake.c testWs_h2 \
  'WsH2ClientHandshake.AnAbsoluteFormTargetGivesSchemeAuthorityAndPath_Rfc8441_4' \
  '        || (form != GHTTP_TARGET_ORIGIN && form != GHTTP_TARGET_ABSOLUTE)) {' \
  '        || (form != GHTTP_TARGET_ORIGIN)) {'

plant ws-h2-target-not-checked-up-front src/http/ws_handshake.c testWs_h2 \
  'WsH2ClientHandshake.AnAsteriskOrAuthorityFormTargetIsInvalidAndTheRequestIsUntouched' \
  '  if (h2) {
    // An Extended CONNECT'"'"'s target is a :path' \
  '  if (0) {
    // An Extended CONNECT'"'"'s target is a :path'

# The two-step GOAWAY (RFC 9113 section 6.8): the announcement carries the real
# last stream id instead of 2^31-1, and holds the server to it, so a stream the
# client opened before it saw the frame is refused.
plant h2-announcement-sends-the-real-id src/http/h2conn.c testH2conn \
  'H2GracefulGoaway.TheAnnouncementNamesTheHighestIdAndNoError_Section6_8' \
  '  GHTTP_Result r = ghttp_h2_write_goaway(c->out, GHTTP_H2_MAX_STREAM_ID,
      GHTTP_H2_NO_ERROR, debug, debug_len);' \
  '  uint32_t planted_last = goaway_id(c);
  GHTTP_Result r = ghttp_h2_write_goaway(c->out, planted_last,
      GHTTP_H2_NO_ERROR, debug, debug_len);'

plant h2-announcement-holds-the-real-id src/http/h2conn.c testH2conn \
  'H2GracefulGoaway.AStreamInFlightIsAcceptedThenTheRealIdIsSentAndLaterStreamsAreRefused_Section6_8' \
  '  c->goaway_sent_last = GHTTP_H2_MAX_STREAM_ID;' \
  '  c->goaway_sent_last = c->last_peer_id;'

# The announcement's refusals: its debug data within the peer's frame size, to
# the octet; only a server; never after a GOAWAY.
plant h2-announcement-debug-one-past-the-frame-size src/http/h2conn.c testH2conn \
  'H2Goaway.ShutdownDebugDataMustFitThePeersFrameSize_Section4_2' \
  '  if (c->role != GHTTP_H2_SERVER || c->goaway_sent
      || debug_len > c->peer.max_frame_size - 8) {' \
  '  if (c->role != GHTTP_H2_SERVER || c->goaway_sent
      || debug_len > c->peer.max_frame_size - 7) {'

plant h2-announcement-at-a-client src/http/h2conn.c testH2conn \
  'H2GracefulGoaway.TheAnnouncementIsRefusedWhereItWouldRaiseTheIdOrHasNoMeaning' \
  '  if (c->role != GHTTP_H2_SERVER || c->goaway_sent
      || debug_len > c->peer.max_frame_size - 8) {' \
  '  if (c->goaway_sent
      || debug_len > c->peer.max_frame_size - 8) {'

plant h2-announcement-after-a-goaway src/http/h2conn.c testH2conn \
  'H2GracefulGoaway.TheAnnouncementIsRefusedWhereItWouldRaiseTheIdOrHasNoMeaning' \
  '  if (c->role != GHTTP_H2_SERVER || c->goaway_sent
      || debug_len > c->peer.max_frame_size - 8) {' \
  '  if (c->role != GHTTP_H2_SERVER
      || debug_len > c->peer.max_frame_size - 8) {'

# Credit is returned only for a stream that existed: a stream never opened (an
# even id is always one) is refused, not taken as closed.
plant h2-consume-on-stream-zero src/http/h2conn.c testH2conn \
  'H2SplitCredit.StreamZeroAnEvenIdAndAStreamNeverOpenedAreRefused' \
  '  if (stream_id == 0) {
    return GHTTP_ERR_INVALID;
  }
  Stream * s = NULL;' \
  '  Stream * s = NULL;'

plant h2-consume-on-an-idle-stream src/http/h2conn.c testH2conn \
  'H2SplitCredit.StreamZeroAnEvenIdAndAStreamNeverOpenedAreRefused' \
  '    case SS_IDLE:
      return GHTTP_ERR_INVALID;
    case SS_CLOSED:' \
  '    case SS_IDLE:
    case SS_CLOSED:'

# A GOAWAY's debug data is bounded by the output limit, and one without debug
# data always goes; refusals above our GOAWAY's last id are not counted as
# resets (section 6.8).
plant h2-goaway-debug-past-the-output-limit src/http/h2conn.c testH2conn \
  'H2Goaway.DebugDataIsBoundedByTheOutputLimitAndAGoawayWithoutItAlwaysGoes' \
  '  return out <= c->limits.max_buffered_bytes
      && frame <= c->limits.max_buffered_bytes - out;' \
  '  return c->limits.max_buffered_bytes > 0 || out + frame > 0;'

plant h2-goaway-without-debug-refused-when-the-output-is-full src/http/h2conn.c testH2conn \
  'H2Goaway.DebugDataIsBoundedByTheOutputLimitAndAGoawayWithoutItAlwaysGoes' \
  '  if (debug_len == 0) {
    return true;
  }
  size_t out = ghttp_buffer_size(c->out);' \
  '  size_t out = ghttp_buffer_size(c->out);'

plant h2-refusal-after-goaway-counted-as-a-reset src/http/h2conn.c testH2conn \
  'H2GracefulGoaway.StreamsRefusedAfterTheGoawayDoNotCountTowardTheResetBudget_Section6_8' \
  '          c, id, GHTTP_H2_REFUSED_STREAM, HOW_SENT_RST, over);' \
  '          c, id, GHTTP_H2_REFUSED_STREAM, HOW_SENT_RST, true);'

# Connection credit and stream credit returned apart (RFC 9113 sections 5.2
# and 6.9): a connection-only consume that returns stream credit as well.
plant h2-connection-consume-returns-stream-credit src/http/h2conn.c testH2conn \
  'H2SplitCredit.AConnectionOnlyConsumeReturnsConnectionCreditAndNoStreamCredit' \
  '  if (r == GHTTP_OK && stream) {' \
  '  if (r == GHTTP_OK && (stream || connection)) {'

plant h2-goaway-debug-over-the-peers-frame-size src/http/h2conn.c testH2conn \
  'H2Goaway.ShutdownDebugDataMustFitThePeersFrameSize_Section4_2' \
  '  // (section 4.2); the frame writer bounds only by the protocol'"'"'s maximum.
  if (debug_len > c->peer.max_frame_size - 8) {' \
  '  // (section 4.2); the frame writer bounds only by the protocol'"'"'s maximum.
  if (0) {'

# Connection credit still held when a stream closes goes back to the
# connection; without it the window shrinks for good. Seen by the h2 harness's
# receive-accounting invariant over the held-credit seeds.
replay_plant h2-closed-stream-keeps-its-held-connection-credit src/http/h2conn.c h2conn \
  'connection receive credit lost or given twice' \
  '  return held > 0 ? credit_connection(c, held) : GHTTP_OK;' \
  '  (void)held;
  return GHTTP_OK;'

replay_plant h2-reset-stream-still-counted-in-the-table src/http/h2conn.c h2conn \
  'the stream table disagrees with itself' \
  '  c->nstreams--;
  if (place != c->nstreams) {' \
  '  c->nstreams -= how == HOW_RECV_RST ? 0u : 1u;
  if (place != c->nstreams && how != HOW_RECV_RST) {'

# The authority grammar and the Host rule built on it (RFC 3986 section 3.2,
# RFC 9112 section 3.2).
plant host-syntax-unchecked src/http/util.c testAuthority \
  'HostField.ARequestWithAnInvalidHostIsRefusedInBothVersions_Rfc9112_3_2' \
  '    if (ghttp_authority_parse(host.value, host.value_len, &authority)
        != GHTTP_OK) {' \
  '    if (0 && ghttp_authority_parse(host.value, host.value_len, &authority)
        != GHTTP_OK) {'

plant host-twice-accepted-in-http10 src/http/util.c testAuthority \
  'HostField.TwoHostsAreRefusedInHttp10AsInHttp11_Rfc9112_3_2' \
  '    if (ghttp_headers_find(h, "host", first + 1) != GHTTP_HEADERS_NPOS) {' \
  '    if (minor == 1 && ghttp_headers_find(h, "host", first + 1) != GHTTP_HEADERS_NPOS) {'

plant authority-two-elisions src/http/authority.c testAuthority \
  'Authority.RefusesWhatTheGrammarDoesNot' \
  '      if (elided) {
        return false;
      }' \
  '      if (elided && 0) {
        return false;
      }'

plant authority-port-unbounded src/http/authority.c testAuthority \
  'Authority.RefusesWhatTheGrammarDoesNot' \
  '      if (port > UINT16_MAX) {' \
  '      if (port > UINT32_MAX / 100) {'

plant authority-brackets-kept src/http/authority.c testAuthority \
  'Authority.EveryHostFormOfRfc3986Section3_2_2' \
  '    a.host = text + 1;' \
  '    a.host = text;'

plant authority-leading-zero-is-ipv4 src/http/authority.c testAuthority \
  'Authority.EveryHostFormOfRfc3986Section3_2_2' \
  '    if (digits == 0 || value > 255 || (digits > 1 && s[i - digits] == '"'"'0'"'"')) {' \
  '    if (digits == 0 || value > 255) {'

# RFC 9112 section 6.3, seen by the harnesses: what the parser was told of the
# request decides, and an interim response does not make it forget.
replay_plant fuzz-head-response-given-a-body src/http/parser.c parse \
  'a response to HEAD or CONNECT was given a body' \
  '    bodyless = p->expect_head || (status >= 100 && status <= 199)' \
  '    bodyless = (status >= 100 && status <= 199)'
# The trailer that ends a compressed message can release more than a part holds.
replay_plant fuzz-ws-ending-unbounded src/http/ws_conn.c ws-session \
  'a delivery larger than the cap' \
  '        c->stream_n ? (uint64_t)c->stream_n + 1 : 0, &more);' \
  '        0, &more);'

replay_plant fuzz-interim-response-forgets-the-method src/http/parser.c roundtrip \
  'a response to HEAD or CONNECT was given a body' \
  '          || ghttp_response_status(p->response) > 199)) {' \
  '          || ghttp_response_status(p->response) > 99)) {'

# A length the writer has to refuse, and the harness's one exception for it.
plant writer-writes-a-length-too-large-to-count src/http/writer.c testWriter \
  'Writer.AResponseLengthTooLargeToCountIsRefusedWhateverTheStatus' \
  '  GHTTP_Result r = as_argument_error(ghttp_response_validate(response));' \
  '  GHTTP_Result r = ghttp_response_validate(response);
  r = r == GHTTP_ERR_LIMIT ? GHTTP_OK : as_argument_error(r);'

replay_plant authority-host-length-past-the-text src/http/authority.c parse \
  'authority does not read back' \
  '  *out = a;
  return GHTTP_OK;' \
  '  a.host_len++;
  *out = a;
  return GHTTP_OK;'

plant h2-count-last-code-merged src/http/h2conn.c testH2conn \
  'H2Counts.EachResetIsCountedByItsCodeAndByWhoSentIt' \
  '  counts[code < GHTTP_H2_COUNT_CODES - 1 ? code : GHTTP_H2_COUNT_CODES - 1]++;' \
  '  counts[code < GHTTP_H2_COUNT_CODES - 2 ? code : GHTTP_H2_COUNT_CODES - 1]++;'

plant h2-count-own-reset-lost src/http/h2conn.c testH2conn \
  'H2Counts.WhatTheConnectionSendsOfItselfIsCountedAndReadAfterItFailed' \
  '  count_code(c->counts.resets_sent, code);
' \
  ''

plant h2-count-callers-reset-lost src/http/h2conn.c testH2conn \
  'H2Counts.EachResetIsCountedByItsCodeAndByWhoSentIt' \
  '  count_code(c->counts.resets_sent, error_code);
' \
  ''

plant h2-count-reset-received-as-sent src/http/h2conn.c testH2conn \
  'H2Counts.EachResetIsCountedByItsCodeAndByWhoSentIt' \
  '  count_code(c->counts.resets_received, f->error_code);' \
  '  count_code(c->counts.resets_sent, f->error_code);'

plant h2-count-failure-goaway-lost src/http/h2conn.c testH2conn \
  'H2Counts.WhatTheConnectionSendsOfItselfIsCountedAndReadAfterItFailed' \
  '      count_code(c->counts.goaways_sent, code);
' \
  '      ;
'

plant h2-count-announcement-lost src/http/h2conn.c testH2conn \
  'H2Counts.AnAnnouncedShutdownIsTwoGoaways' \
  '  count_code(c->counts.goaways_sent, GHTTP_H2_NO_ERROR);
' \
  ''

plant h2-count-shutdown-goaway-lost src/http/h2conn.c testH2conn \
  'H2Counts.EachGoawayIsCountedByItsCodeAndByWhoSentIt' \
  '  count_code(c->counts.goaways_sent, error_code);
' \
  ''

plant h2-count-goaway-received-before-its-check src/http/h2conn.c testH2conn \
  'H2Counts.AGoawayThatIsRefusedIsNotCounted' \
  '  if (c->goaway_received && f->last_stream_id > c->goaway_received_last) {
    return proto' \
  '  if (c->goaway_received && f->last_stream_id > c->goaway_received_last) {
    count_code(c->counts.goaways_received, f->error_code);
    return proto'

plant h2-count-goaway-not-written src/http/h2conn.c testH2conn \
  'H2SplitCredit.AnAllocationRefusedByTheAnnouncementOrASplitConsumeIsOom' \
  '        == GHTTP_OK) {
      count_code(c->counts.goaways_sent, code);' \
  '        != GHTTP_ERR_INVALID) {
      count_code(c->counts.goaways_sent, code);'

plant h2-counts-size-unset src/http/h2conn.c testH2conn \
  'H2Counts.NothingIsCountedOnAConnectionThatHasOnlyServed' \
  '  *out = c->counts;
  out->size = sizeof(*out);' \
  '  *out = c->counts;'

# What stood on the stack and is overwritten: each overwriting left out, or made
# to cover less than was written.
plant ws-unmasked-piece-left src/http/ws_conn.c testWiping \
  'Wiping.AMaskedPayloadIsNotLeft @ wipe-unmask' \
  '  (void)gsec_wipe(piece, touched);' \
  '  (void)touched;'

plant ws-unmasked-piece-left-by-the-longest src/http/ws_conn.c testWiping \
  'Wiping.AMaskedPayloadIsNotLeft @ wipe-unmask' \
  '          *touched = k > *touched ? k : *touched;' \
  '          *touched = k;'

plant ws-unmasked-piece-left-on-error src/http/ws_conn.c testWiping \
  'Wiping.AMaskedPayloadIsNotLeftWhenTheConnectionFails @ wipe-unmask-error' \
  '  (void)gsec_wipe(piece, touched);' \
  '  if (r == GHTTP_OK) {
    (void)gsec_wipe(piece, touched);
  }'

plant ws-inflated-piece-left src/http/ws_deflate.c testWiping \
  'Wiping.WhatWasInflatedIsNotLeft @ wipe-inflate' \
  '      inflate_through(d, in, n, out, stop, used, more, piece, &touched);
  (void)gsec_wipe(piece, touched);' \
  '      inflate_through(d, in, n, out, stop, used, more, piece, &touched);'

plant ws-inflated-piece-left-by-the-longest src/http/ws_internal.h testWiping \
  'Wiping.WhatWasInflatedIsNotLeft @ wipe-inflate' \
  '  if (n > *touched) {' \
  '  if (n > 0) {'

plant ws-inflated-surplus-left src/http/ws_deflate.c testWiping \
  'Wiping.WhatTheDecompressorWritesPastItsOutputIsNotLeft @ wipe-inflate-surplus' \
  '#define PIECE_SURPLUS 64u' \
  '#define PIECE_SURPLUS 0u'

plant ws-inflated-probe-left src/http/ws_deflate.c testWiping \
  'Wiping.TheOctetThatShowsAMessageWasCutOffIsNotLeft @ wipe-inflate-probe' \
  '    (void)gsec_wipe(room, sizeof(room));' \
  ''

plant ws-failed-call-believed src/http/ws_internal.h testWs_deflate \
  'WsDeflatePiece.AllOfWhatAFailedCallWasGivenIsOverwritten @ wipe-count-on-error' \
  '  size_t n = ok && room - used > surplus' \
  '  (void)ok;
  size_t n = room - used > surplus'

plant ws-inflated-piece-left-on-limit src/http/ws_deflate.c testWiping \
  'Wiping.WhatWasInflatedIsNotLeftWhenAPartOrALimitStopsIt @ wipe-inflate-error' \
  '      inflate_through(d, in, n, out, stop, used, more, piece, &touched);
  (void)gsec_wipe(piece, touched);' \
  '      inflate_through(d, in, n, out, stop, used, more, piece, &touched);
  (void)gsec_wipe(piece, r == GHTTP_OK ? touched : 0);'

plant ws-inflated-piece-left-on-corrupt src/http/ws_deflate.c testWiping \
  'Wiping.WhatWasInflatedIsNotLeftWhenTheDataIsCorrupt @ wipe-inflate-corrupt' \
  '    ghttp_ws_piece_touch(
        touched, s == GCOMP_OK, dst.used, PIECE_SURPLUS, want);
    if (s != GCOMP_OK) {
      return from_gcomp(s);
    }' \
  '    if (s != GCOMP_OK) {
      return from_gcomp(s);
    }
    ghttp_ws_piece_touch(
        touched, s == GCOMP_OK, dst.used, PIECE_SURPLUS, want);'

plant ws-masked-piece-left src/http/ws_conn.c testWiping \
  'Wiping.AMessageSentIsNotLeft @ wipe-mask' \
  '    (void)gsec_wipe(tmp, len < sizeof(tmp) ? len : sizeof(tmp));' \
  ''

plant ws-deflated-piece-left src/http/ws_deflate.c testWiping \
  'Wiping.ACompressedMessageSentIsNotLeft @ wipe-deflate' \
  '  GHTTP_Result r = compress_through(d, in, n, fin, out, piece, &touched);
  (void)gsec_wipe(piece, touched);' \
  '  GHTTP_Result r = compress_through(d, in, n, fin, out, piece, &touched);'

plant ws-deflated-update-left src/http/ws_deflate.c testWiping \
  'Wiping.ALongCompressedMessageSentIsNotLeft @ wipe-deflate-update' \
  '    gcomp_status_t s = gcomp_encoder_update(d->enc, &src, &dst);
    ghttp_ws_piece_touch(touched, s == GCOMP_OK, dst.used, 0, PIECE);' \
  '    gcomp_status_t s = gcomp_encoder_update(d->enc, &src, &dst);'

plant h2-ping-left src/http/h2conn.c testWiping \
  'Wiping.AnHttp2PingIsNotLeft @ wipe-ping' \
  '    (void)gsec_wipe(f.ping, sizeof(f.ping));' \
  ''

plant ws-close-reason-left src/http/ws_conn.c testWiping \
  'Wiping.TheReasonOfACloseSentIsNotLeft @ wipe-close-reason' \
  '  (void)gsec_wipe(body, n);' \
  ''

plant ws-key-left src/http/ws_handshake.c testWiping \
  'Wiping.AHandshakesKeyIsNotLeft @ wipe-key' \
  '  (void)gsec_wipe(in, sizeof(in));' \
  ''

plant ws-key-decoded-left src/http/ws_handshake.c testWiping \
  'Wiping.AHandshakesKeyIsNotLeft @ wipe-key-decoded' \
  '  (void)gsec_wipe(raw, sizeof(raw));' \
  ''

plant h2-lowered-name-left src/http/h2msg.c testWiping \
  'Wiping.AFieldNameLoweredForHttp2IsNotLeft @ wipe-field-name' \
  '    (void)gsec_wipe(stack, f->name_len);' \
  ''

# The linker flag that binds functions at load: without it the first call after
# a payload has been copied leaves the registers it was copied with. The gate
# that reads the shared library for it, check-harden, has a control of its own.
plant functions-bound-late Makefile testWiping \
  'Wiping.AMaskedPayloadIsNotLeft @ wipe-unmask' \
  'HARDEN_LDFLAGS := -Wl,-z,relro,-z,now' \
  'HARDEN_LDFLAGS := -Wl,-z,norelro,-z,lazy'

# One Huffman code changed in the generated HPACK tables, which a gate of their
# own checks against the RFC, not a unit test.
hpack_plant hpack-table-edit src/http/hpack_tables.c

# ---- The rules for sending -------------------------------------------------------

plant rules-value-unchecked src/http/rules.c testRules \
  'RulesField.NoneCanSplitTheHead @ rules-field-value' \
  '  return ghttp_is_token(name, name_len) && ghttp_is_field_text(value, value_len);' \
  '  return ghttp_is_token(name, name_len);'

plant rules-name-unchecked src/http/rules.c testRules \
  'RulesField.NoneCanSplitTheHead @ rules-field-name' \
  '  return ghttp_is_token(name, name_len) && ghttp_is_field_text(value, value_len);' \
  '  return name_len != 0 && ghttp_is_field_text(value, value_len);'

# Content-Type let into a trailer section.
plant rules-trailer-content-type src/http/rules.c testRules \
  'RulesField.WhatHasToBeKnownFirstIsNoTrailer @ rules-trailer' \
  '      "content-type", "content-encoding",' \
  '      "content-encoding",'

# The framing of the message, given again after it.
plant rules-trailer-framing src/http/rules.c testRules \
  'RulesField.WhatHasToBeKnownFirstIsNoTrailer @ rules-trailer' \
  '      "content-length", "transfer-encoding", "te",' \
  '      "te",'

# The policy allowed in a trailer section.
plant rules-trailer-hsts src/http/rules.c testRules \
  'RulesField.WhatHasToBeKnownFirstIsNoTrailer @ rules-trailer' \
  '      "strict-transport-security",' \
  '      "x-never-sent",'

# A 204 framed as content, so Content-Length goes on it.
plant rules-content-on-204 src/http/rules.c testRules \
  'RulesContent.HeadOneXxTwoOhFourAndThreeOhFourHaveNone @ rules-content-status' \
  '  if (status < 200 || status == 204 || status == 304 || head) {' \
  '  if (status < 200 || status == 304 || head) {'

plant rules-content-to-head src/http/rules.c testRules \
  'RulesContent.HeadOneXxTwoOhFourAndThreeOhFourHaveNone @ rules-content-head' \
  '  if (status < 200 || status == 204 || status == 304 || head) {' \
  '  if (status < 200 || status == 204 || status == 304 || (head && status > 599)) {'

# A 2xx to CONNECT framed as content, so it gets Transfer-Encoding.
plant rules-tunnel-framed src/http/rules.c testRules \
  'RulesContent.ATwoXxToConnectIsATunnelAndOnlyThat @ rules-content-tunnel' \
  '  } else if (status < 300 && connect) {' \
  '  } else if (status < 200 && connect) {'

plant rules-length-short src/http/rules.c testRules \
  'RulesLength.FramedContentMustMeetItsDeclaredLengthExactly @ rules-length-short' \
  '      && count->sent != count->length) {' \
  '      && count->sent > count->length) {'

plant rules-length-long src/http/rules.c testRules \
  'RulesLength.FramedContentMustMeetItsDeclaredLengthExactly @ rules-length-long' \
  '  const uint64_t most = count->declared ? count->length : UINT64_MAX;' \
  '  const uint64_t most = UINT64_MAX;'

plant rules-length-wraps src/http/rules.c testRules \
  'RulesLength.UndeclaredFramedContentHasNoBound @ rules-length-wrap' \
  '  if ((uint64_t)n > most - count->sent) {' \
  '  if (count->declared && (uint64_t)n > most - count->sent) {'

# The length of a response to HEAD taken as content that is owed.
plant rules-length-head-owed src/http/rules.c testRules \
  'RulesLength.ADeclaredLengthWithNoContentIsNotAShortfall @ rules-length-none-end' \
  '  if (count->rule == GHTTP_CONTENT_FRAMED && count->declared' \
  '  if (count->rule != GHTTP_CONTENT_TUNNEL && count->declared'

plant rules-length-head-content src/http/rules.c testRules \
  'RulesLength.ADeclaredLengthWithNoContentIsNotAShortfall @ rules-length-none-add' \
  '  if (count->rule == GHTTP_CONTENT_NONE) {' \
  '  if (count->rule == GHTTP_CONTENT_NONE && !count->declared) {'

plant rules-length-tunnel src/http/rules.c testRules \
  'RulesLength.ATunnelDeclaresNoLength @ rules-length-tunnel' \
  '      if (declared) {' \
  '      if (declared && length == 0) {'

# ---- Run what was queued above ---------------------------------------------------

# ---- The WebSocket session and the rate it holds a peer to ----------------------

plant rate-floor-missing src/http/rate.c testRate \
  'Rate.AWindowAtTheFloorPassesAndOneByteBelowFails' \
  '      r->failed = 1;
      break;' \
  '      break;'

plant rate-floor-of-its-own src/http/rate.c testRate \
  'Rate.AWindowAtTheFloorPassesAndOneByteBelowFails' \
  '(uint64_t)min_bytes_per_second * window_ms' \
  '(uint64_t)(1000 + 0 * min_bytes_per_second) * window_ms'

plant session-role-client src/http/ws_session.c testWs_session \
  'WsSession.MaskedTextAndBinaryMessagesAreDelivered @ role-client' \
  'ghttp_ws_conn_create(a, p->role, &l, p->negotiated, &ws->c)' \
  'ghttp_ws_conn_create(a, GHTTP_WS_CLIENT, &l, p->negotiated, &ws->c)'

plant session-ping-delivered src/http/ws_session.c testWs_session \
  'WsSession.AFragmentedMessageIsOneDeliveryAndAPingInsideItIsAnswered @ ping-delivered' \
  '    if (ev.type == GHTTP_WS_EVENT_TEXT || ev.type == GHTTP_WS_EVENT_BINARY
        || ev.type == GHTTP_WS_EVENT_CLOSE) {' \
  '    if (ev.type == GHTTP_WS_EVENT_TEXT || ev.type == GHTTP_WS_EVENT_BINARY
        || ev.type == GHTTP_WS_EVENT_PING || ev.type == GHTTP_WS_EVENT_CLOSE) {'

plant session-read-ahead src/http/ws_session.c testWs_session \
  'WsSession.ItDecodesOneDeliveryAndStopsThere @ read-ahead' \
  '  while (!ws->held_set && !ws->held_app && !is_over(ws)) {' \
  '  while (!ws->held_app && !is_over(ws)) {'

plant session-message-default src/http/ws_session.c testWs_session \
  'WsSession.AMessageOfTheCapIsDeliveredAndOneOctetMoreIsNot @ message-default' \
  '  l.max_frame_payload = min_u64(' \
  '  l.max_message_bytes = (uint64_t)16 << 20;
  l.max_frame_payload = min_u64('

plant session-frame-cap-not-applied src/http/ws_session.c testWs_session \
  'WsSession.AFrameHeaderPastTheFrameCapIsRefusedBeforeItsPayload @ frame-cap-16' \
  '  l.max_frame_payload = min_u64(l.max_frame_payload, l.max_message_bytes);' \
  '  l.max_frame_payload = l.max_message_bytes;'

plant session-fragments-unset src/http/ws_session.c testWs_session \
  'WsSession.TheFragmentCapIsTheServers @ fragments-unset' \
  '  GHTTP_WsLimits l = p->limits;' \
  '  GHTTP_WsLimits l = p->limits;
  l.max_fragments = GHTTP_WS_DEFAULT_MAX_FRAGMENTS;'

plant session-control-unset src/http/ws_session.c testWs_session \
  'WsSession.TheControlFrameCapIsTheServersAndCountsPerInterval @ control-unset' \
  '  GHTTP_WsLimits l = p->limits;' \
  '  GHTTP_WsLimits l = p->limits;
  l.max_control_per_interval = GHTTP_WS_DEFAULT_MAX_CONTROL_PER_INTERVAL;'

plant session-codec-unticked src/http/ws_session.c testWs_session \
  'WsSession.APeerThatPingsEveryThirtySecondsLivesForHoursOfVirtualTime @ codec-unticked' \
  '  ghttp_ws_conn_tick(ws->c, ws->now);
}' \
  '  (void)0;
}'

plant session-stream-chunk-unset src/http/ws_session.c testWs_session \
  'WsSessionStream.APartIsAtMostTheChunkAndThePartsJoinToTheMessage @ stream-chunk-unset' \
  'ghttp_ws_conn_set_streaming(ws->c, part)' \
  'ghttp_ws_conn_set_streaming(ws->c, (size_t)1 << 20)'

plant session-stream-total-uncapped src/http/ws_session.c testWs_session \
  'WsSessionStream.TheMessageCapIsTheWholeMessagesNotAParts @ stream-total-uncapped' \
  '  l.max_buffered_bytes = ws->buffered_max;' \
  '  l.max_message_bytes = part != 0 ? (uint64_t)1 << 40 : l.max_message_bytes;
  l.max_buffered_bytes = ws->buffered_max;'

plant session-pending-end src/http/ws_session.c testWs_session \
  'WsSessionStream.AFrameThatEndsWhereAPartDoesIsFinishedWithNoFurtherOctet @ pending-end' \
  '  return ws && ws->pump_after && !ws->held_set && !ws->held_app && !is_over(ws);' \
  '  return (ws != NULL) && 0;'

plant session-no-ping src/http/ws_session.c testWs_session_timers \
  'WsSessionTimers.APingGoesOutAtTheIntervalAndNotAMillisecondBefore @ no-ping' \
  '      (void)ghttp_ws_conn_send_ping(ws->c, NULL, 0);' \
  '      (void)0;'

plant session-ping-from-open src/http/ws_session.c testWs_session_timers \
  'WsSessionTimers.TheIntervalRunsFromTheLastFrameReceivedNotFromTheOpening @ ping-from-open' \
  '    rearm_ping(ws, ws->now);
    rearm_idle(ws, ws->now);
  }
  if (!now_in) {' \
  '    rearm_idle(ws, ws->now);
  }
  if (!now_in) {'

plant session-pong-no-reset src/http/ws_session.c testWs_session_timers \
  'WsSessionTimers.AnyFrameRestartsTheIdleTimeAPongIncluded @ pong-no-reset' \
  '    rearm_idle(ws, ws->now);
  }
  if (!now_in) {' \
  '  }
  if (!now_in) {'

plant session-idle-never src/http/ws_session.c testWs_session_timers \
  'WsSessionTimers.APeerThatIsSilentForTheIdleTimeIsClosedWith1000 @ idle-never' \
  '    if (now >= ws->idle_at) {' \
  '    if (0 && now >= ws->idle_at) {'

plant session-idle-while-paused src/http/ws_session.c testWs_session_timers \
  'WsSessionTimers.ThePeersClocksStandStillWhileTheApplicationIsNotReading @ idle-while-paused' \
  '  return !ws->frozen && ws->phase == GHTTP_WS_SESSION_OPEN;' \
  '  return ws->phase == GHTTP_WS_SESSION_OPEN;'

plant session-frame-clock-header src/http/ws_session.c testWs_session_timers \
  'WsSessionTimers.ThePartOfAHeaderIsAFrameInProgressToo @ frame-clock-header' \
  '    ws->fr_on = 1;
    ghttp_rate_progress(&ws->fr, ws->now, n);' \
  '    ws->fr_on = n > 1;
    ghttp_rate_progress(&ws->fr, ws->now, n);'

plant session-frame-clock-per-message src/http/ws_session.c testWs_session_timers \
  'WsSessionTimers.EachFrameOfAMessageHasAClockOfItsOwn @ frame-clock-per-message' \
  '    ghttp_rate_start(&ws->fr, ws->now, ws->frame_pace.grace_ms);
    ws->fr_on = 1;' \
  '    if (ws->fr.last == 0) {
      ghttp_rate_start(&ws->fr, ws->now, ws->frame_pace.grace_ms);
    }
    ws->fr_on = 1;'

plant session-frame-rate-floor src/http/ws_session.c testWs_session_timers \
  'WsSessionTimers.OneOctetASecondInsideABigFrameIsProgressAndStillBelowTheFloor @ frame-rate-floor' \
  '  ws->frame_pace = p->frame_pace;' \
  '  ws->frame_pace = p->frame_pace;
  ws->frame_pace.min_bytes_per_second = 0;'

plant session-close-timer-from-queue src/http/ws_session.c testWs_session_timers \
  'WsSessionTimers.ThePeerOwesAnAnswerFromTheMomentOurCloseHasLeft @ close-timer-from-queue' \
  '    ws->we_closed_first = st == GHTTP_WS_STATE_CLOSING;' \
  '    ws->we_closed_first = st == GHTTP_WS_STATE_CLOSING;
    ws->close_timer_on = ws->we_closed_first;
    ws->close_at = ghttp_rate_add_sat(ws->now, ws->close_ms);'

plant session-close-timer-off src/http/ws_session.c testWs_session_timers \
  'WsSessionTimers.ThePeerOwesAnAnswerFromTheMomentOurCloseHasLeft @ close-timer-off' \
  '  if (ws->close_timer_on && ws->phase == GHTTP_WS_SESSION_CLOSING && now >= ws->close_at) {' \
  '  if (0 && ws->close_timer_on && ws->phase == GHTTP_WS_SESSION_CLOSING && now >= ws->close_at) {'

plant session-write-clock-h1 src/http/ws_session.c testWs_session_timers \
  'WsSessionTimers.OutputThePeerDoesNotTakeEndsTheWebSocketAfterTheStall @ write-clock-h1' \
  '  if (ws->wr_on && out_size(ws) > 0) {' \
  '  if (0 && ws->wr_on && out_size(ws) > 0) {'

plant session-drain-no-1001 src/http/ws_session.c testWs_session_timers \
  'WsSessionTimers.AStopSendsCloseGoingAway @ drain-no-1001' \
  '    close_for(ws, 1001, "going away");' \
  '    (void)0;'

plant session-drain-past-deadline src/http/ws_session.c testWs_session_timers \
  'WsSessionTimers.AStopEndsAWebSocketWhoseDeadlineComesBeforeTheCloseTimer @ drain-past-deadline' \
  '  if (ws->drain_on && now >= ws->drain_at) {' \
  '  if (0 && ws->drain_on && now >= ws->drain_at) {'

plant session-send-backpressure-fails src/http/ws_session.c testWs_session_send \
  'WsSessionSend.TheQueueIsBoundedAndASendTakesWhatFitsAndSucceeds @ send-backpressure' \
  '    if (ghttp_ws_conn_output_size(ws->c) >= ws->output_max) {
      break;
    }' \
  '    if (ghttp_ws_conn_output_size(ws->c) >= ws->output_max) {
      result = GHTTP_ERR_LIMIT;
      break;
    }'

plant session-send-unbounded src/http/ws_session.c testWs_session_send \
  'WsSessionSend.TheQueueIsBoundedAndASendTakesWhatFitsAndSucceeds @ send-unbounded' \
  '    if (ghttp_ws_conn_output_size(ws->c) >= ws->output_max) {
      break;
    }' \
  '    if (0) {
      break;
    }'

plant session-send-call-cap src/http/ws_session.c testWs_session_send \
  'WsSessionSend.ACallOverTheMessageCapQueuesNothing @ send-call-cap' \
  '  if (len > ws->max_message || ws->send_total > ws->max_message - len) {' \
  '  if (ws->send_total > ws->max_message - len) {'

plant session-send-total-cap src/http/ws_session.c testWs_session_send \
  'WsSessionSend.ACallOverTheMessageCapQueuesNothing @ send-total-cap' \
  '  if (len > ws->max_message || ws->send_total > ws->max_message - len) {' \
  '  if (len > ws->max_message) {'

plant session-send-utf8-unchecked src/http/ws_session.c testWs_session_send \
  'WsSessionSend.TextThatIsNotUtf8IsRefusedBeforeAnyOfItIsQueued @ send-utf8-unchecked' \
  '    if (len > 0 && ghttp_ws_utf8_feed(&v, data, len) != GHTTP_OK) {
      return GHTTP_ERR_INVALID;
    }' \
  '    (void)v;'

plant session-deflate-min src/http/ws_session.c testWs_session_deflate \
  'WsSessionDeflate.ShortMessagesGoOutUncompressedAndLongOnesCompressed @ deflate-min' \
  '  ghttp_ws_conn_set_compress_min(ws->c, p->compress_min_bytes);' \
  '  ghttp_ws_conn_set_compress_min(ws->c, 0);'

plant session-deflate-uncounted src/http/ws_session.c testWs_session_deflate \
  'WsSessionDeflate.ACompressionAllocationGoesThroughTheWebSocketsAllocator @ deflate-uncounted' \
  'ghttp_ws_conn_create(a, p->role, &l, p->negotiated, &ws->c)' \
  'ghttp_ws_conn_create(NULL, p->role, &l, p->negotiated, &ws->c)'

plant session-limits-unpassed src/http/ws_session.c testWs_session_deflate \
  'WsSessionDeflate.AMessageThatInflatesPastTheCapIsRefusedAtTheOctetAndHeldNoLarger @ bomb-uncapped' \
  'ghttp_ws_conn_create(a, p->role, &l, p->negotiated, &ws->c)' \
  'ghttp_ws_conn_create(a, p->role, NULL, p->negotiated, &ws->c)'

plant session-ratio-unset src/http/ws_session.c testWs_session_deflate \
  'WsSessionDeflate.TheExpansionRatioLimitEndsABombEarlierThanTheMessageCap @ ratio-unset' \
  '  GHTTP_WsLimits l = p->limits;' \
  '  GHTTP_WsLimits l = p->limits;
  l.max_expansion_ratio = GHTTP_WS_DEFAULT_MAX_EXPANSION_RATIO;'

replay_plant fuzz-ws-ping-clock src/http/ws_session.c ws-session \
  'a tick left a deadline that is not in the future' \
  '      ws->ping_at = ghttp_rate_add_sat(ws->ping_at, ws->ping_ms);
      if (ws->ping_at <= now) {
        ws->ping_at = ghttp_rate_add_sat(now, ws->ping_ms);
      }' \
  ''

replay_plant fuzz-ws-read-ahead src/http/ws_session.c ws-session \
  'octets were read while a delivery was held' \
  '  while (!ws->held_set && !ws->held_app && !is_over(ws)) {' \
  '  while (!ws->held_app && !is_over(ws)) {'

replay_plant fuzz-ws-part-over-chunk src/http/ws_session.c ws-session \
  'a delivery larger than the cap' \
  'ghttp_ws_conn_set_streaming(ws->c, part)' \
  'ghttp_ws_conn_set_streaming(ws->c, part * 2)'

replay_plant fuzz-ws-abort-silent src/http/ws_session.c ws-session \
  'an aborted WebSocket delivered no CLOSE' \
  '  }
  end_event(ws, 1006);
}' \
  '  }
}'

replay_plant fuzz-ws-close-twice src/http/ws_session.c ws-session \
  'has_delivery disagrees with take' \
  '  if (ws->final_pending && !ws->final_delivered) {' \
  '  if (ws->final_pending) {'

replay_plant fuzz-ws-memory-bound src/http/ws_session.c ws-session \
  'the session held more memory than its limits allow' \
  '  ws->a = a;
' \
  '  ws->a = a;
  (void)gcu_allocator_malloc(a, (size_t)8 << 20);
'

replay_plant fuzz-ws-leak src/http/ws_session.c ws-session \
  'memory was left allocated after destroy' \
  '  if (ws) {
    ghttp_ws_conn_destroy(ws->c);
    gcu_allocator_free(ws->a, ws);' \
  '  if (ws) {
    gcu_allocator_free(ws->a, ws);'

plant session-unfreeze-keeps-frame-clock src/http/ws_session.c testWs_session_verify \
  'WsSessionVerify.AFrameClockStartsAgainWhenTheApplicationReadsAfterAHeldPart @ unfreeze-restarts-frame-clock' \
  '  arm_peer_clocks(ws, now);
  if (ws->fr_on) {
    ghttp_rate_restart(&ws->fr, now);
  }
}' \
  '  arm_peer_clocks(ws, now);
}'

plant session-ping-no-catch-up src/http/ws_session.c testWs_session_verify \
  'WsSessionVerify.APingAfterALongGapIsOneAndTheNextIsAnIntervalFromNow @ ping-catch-up' \
  '      if (ws->ping_at <= now) {
        ws->ping_at = ghttp_rate_add_sat(now, ws->ping_ms);
      }
' \
  ''

plant session-second-stop-ignored src/http/ws_session.c testWs_session_verify \
  'WsSessionVerify.ASecondStopWithAnEarlierDeadlineMovesTheDeadlineUp @ second-stop-earlier' \
  '  if (!ws->drain_on || deadline_ms < ws->drain_at) {' \
  '  if (!ws->drain_on) {'

plant session-write-deadline-no-window src/http/ws_session.c testWs_session_verify \
  'WsSessionVerify.TheWriteDeadlineIsTheEarlierOfTheStallAndTheEndOfTheRateWindow @ write-window-in-deadline' \
  'min_u64(ghttp_rate_stall_at(&ws->wr, ws->write_pace.stall_ms),
                            ghttp_rate_window_end(&ws->wr, ws->write_pace.window_ms))' \
  'ghttp_rate_stall_at(&ws->wr, ws->write_pace.stall_ms)'

plant session-oom-after-close-kept-open src/http/ws_session.c testWs_session_verify \
  'WsSessionVerify.AnAllocationFailureAfterOurCloseEndsTheWebSocketAtOnce @ oom-after-close' \
  '    end_event(ws, 1011);
  } else {
    abort_ws(ws);
  }' \
  '    end_event(ws, 1011);
  }'

plant session-close-timer-early src/http/ws_session.c testWs_session_verify \
  'WsSessionVerify.AnIdleCloseWithASilentPeerEndsAtTheCloseTime @ close-silent-peer' \
  'now >= ws->close_at) {
    tell(ws, GHTTP_WS_REPORT_NO_CLOSE);' \
  'now + 1 >= ws->close_at) {
    tell(ws, GHTTP_WS_REPORT_NO_CLOSE);'

plant session-frame-stall-early src/http/ws_session.c testWs_session_verify \
  'WsSessionVerify.AFrameCutAtEveryOctetIsHeldToTheStallTimeAndNotBeyond @ cut-frame-stall' \
  'now >= ghttp_rate_stall_at(&ws->fr, ws->frame_pace.stall_ms)) {' \
  'now + 1 >= ghttp_rate_stall_at(&ws->fr, ws->frame_pace.stall_ms)) {'

plant session-idle-state-kept src/http/ws_session.c testWs_session_verify \
  'WsSessionVerify.ThousandIdleCompressedConnectionsHoldNoCompressionState @ idle-state-per-connection' \
  '  ws->output_max = p->output_max_bytes;
' \
  '  ws->output_max = p->output_max_bytes;
  (void)gcu_allocator_malloc(a, 65536);
'

plant session-worst-case-exceeded src/http/ws_session.c testWs_session_verify \
  'WsSessionVerify.TheWorstCaseOfOneConnectionAtTheDefaultsIsWithinTheStatedFigure @ worst-case-memory' \
  '  binary = binary != 0;
  end = end != 0;
' \
  '  binary = binary != 0;
  end = end != 0;
  (void)gcu_allocator_malloc(ws->a, (size_t)1 << 20);
'

plant session-send-failure-swallowed src/http/ws_session.c testWs_session_parity \
  'WsSessionParity.EveryAllocationFailingInTurnEndsAWebSocketAndLeaksNothing @ sweep-send-outcome' \
  '      result = after_send(ws, r);
      break;' \
  '      (void)after_send(ws, r);
      break;'

plant session-create-leak-on-error src/http/ws_session.c testWs_session_parity \
  'WsSessionParity.EveryAllocationFailingInTurnEndsAWebSocketAndLeaksNothing @ sweep-leak' \
  '  if (r != GHTTP_OK) {
    ghttp_ws_session_destroy(ws);' \
  '  if (r != GHTTP_OK) {'

plant session-admit-not-worst src/http/ws_session.c testWs_session_review \
  'WsSessionReview.ACompressedFrameIsAdmittedWhenTheQueueIsJustUnderItsBound @ send-compressed-admit' \
  'ws->output_max + FRAME_WORST(ws->quantum) + CONTROL_SLACK;' \
  'ws->output_max + ws->quantum + CONTROL_SLACK;'

plant session-ping-unreserved src/http/ws_session.c testWs_session_review \
  'WsSessionReview.AnApplicationThatPingsInALoopIsRefusedBeforeTheRoomOfTheCloseAndThePongIsUsed @ ping-unreserved' \
  '  const size_t reserve = 2 * (header + GHTTP_WS_MAX_CONTROL_PAYLOAD);' \
  '  const size_t reserve = 0;'

plant session-drain-close-gated-on-room src/http/ws_session.c testWs_session_review \
  'WsSessionReview.AStopSendsItsCloseWithTheQueueFullOfPings @ drain-full-queue' \
  '  if (ws->phase == GHTTP_WS_SESSION_OPEN) {
    close_for(ws, 1001, "going away");' \
  '  if (ws->phase == GHTTP_WS_SESSION_OPEN && ghttp_ws_conn_output_size(ws->c) < ws->output_max) {
    close_for(ws, 1001, "going away");'

plant session-idle-close-gated-on-room src/http/ws_session.c testWs_session_review \
  'WsSessionReview.TheIdleCloseIsQueuedWithTheQueueFullAndNoDeadlineIsLeftInThePast @ idle-full-queue' \
  '      close_for(ws, 1000, "idle");' \
  '      if (ghttp_ws_conn_output_size(ws->c) < ws->output_max) {
        close_for(ws, 1000, "idle");
      }'

plant session-ping-clock-stuck src/http/ws_session.c testWs_session_review \
  'WsSessionReview.APingThatCannotBeQueuedStillMovesItsClock @ ping-clock-stuck' \
  '        sync(ws);
      }
      ws->ping_at = ghttp_rate_add_sat(ws->ping_at, ws->ping_ms);
      if (ws->ping_at <= now) {
        ws->ping_at = ghttp_rate_add_sat(now, ws->ping_ms);
      }
' \
  '        sync(ws);
        ws->ping_at = ghttp_rate_add_sat(ws->ping_at, ws->ping_ms);
        if (ws->ping_at <= now) {
          ws->ping_at = ghttp_rate_add_sat(now, ws->ping_ms);
        }
      }
'

plant session-write-grace-once src/http/ws_session.c testWs_session_review \
  'WsSessionReview.TheWriteGraceAppliesToOutputThatBeginsLongAfterTheLast @ write-grace-per-output' \
  '    ghttp_rate_set_grace(&ws->wr, ws->now, ws->write_pace.grace_ms);
' \
  ''

plant session-held-kept-on-close src/http/ws_session.c testWs_session_review \
  'WsSessionReview.ACloseSentWhileAMessageIsHeldIsAnsweredAndTheCloseTimerDoesNotRunOut @ close-while-held' \
  '    if (discarding(ws) && ws->held_set && ws->held.type == GHTTP_WS_DELIVERY_MESSAGE) {' \
  '    if (0 && discarding(ws) && ws->held_set && ws->held.type == GHTTP_WS_DELIVERY_MESSAGE) {'

plant session-closing-keeps-messages src/http/ws_session.c testWs_session_review \
  'WsSessionReview.ACloseSentWhileAMessageIsHeldIsAnsweredAndTheCloseTimerDoesNotRunOut @ closing-discards' \
  'EVENT_BINARY) && discarding(ws)) {' \
  'EVENT_BINARY) && 0 && discarding(ws)) {'

plant session-reoffer-unchecked src/http/ws_session.c testWs_session_review \
  'WsSessionReview.TheRemainderOfATextMessageIsCheckedWhateverWasOfferedBefore @ reoffer-validated' \
  '  if (!binary) {
    // The whole call before any of it: nothing is queued from text that is not UTF-8.' \
  '  if (!binary && !ws->send_open) {
    // The whole call before any of it: nothing is queued from text that is not UTF-8.'

plant session-chunk-above-frame src/http/ws_session.c testWs_session_review \
  'WsSessionReview.APartIsNeverLargerThanTheFrameItIsCutFromWhateverTheChunkSays @ chunk-lowered-to-frame' \
  'min_u64(min_u64(p->part_bytes, l.max_frame_payload), (uint64_t)1 << 30)' \
  'min_u64(p->part_bytes, (uint64_t)1 << 30)'

plant session-output-wrap-unchecked src/http/ws_session.c testWs_session_review \
  'WsSessionReview.AnOutputBoundThatTheMarginWouldWrapIsRefusedAtCreation @ output-wrap-create' \
  'p->output_max_bytes <= SIZE_MAX / 4' \
  'p->output_max_bytes <= SIZE_MAX'

plant session-read-after-close src/http/ws_session.c testWs_session_review \
  'WsSessionReview.OctetsAfterThePeersCloseAreNotReadAndNotAnError @ after-close-unread' \
  '  return ws && !ws->held_set && !ws->held_app && !is_over(ws);' \
  '  return ws && !ws->held_set && !ws->held_app && ws->phase < GHTTP_WS_SESSION_ABORTED;'

plant rate-floor-at-the-floor-fails src/http/rate.c testRate \
  'Rate.AWindowAtTheFloorPassesAndOneByteBelowFails' \
  '    if (r->win_bytes * 1000u < (uint64_t)min_bytes_per_second * window_ms) {' \
  '    if (r->win_bytes * 1000u <= (uint64_t)min_bytes_per_second * window_ms) {'

plant rate-restart-forgets-grace src/http/rate.c testRate \
  'Rate.ARestartKeepsTheGraceAndForgetsTheWindowBeforeIt' \
  'void ghttp_rate_restart(GHTTP_Rate * r, uint64_t now) {
  r->last = now;
  r->win_start = now > r->grace_end ? now : r->grace_end;' \
  'void ghttp_rate_restart(GHTTP_Rate * r, uint64_t now) {
  r->last = now;
  r->win_start = now;'

plant rate-counts-before-the-window src/http/rate.c testRate \
  'Rate.OctetsBeforeTheWindowOpensAreNotCountedButAreProgress' \
  '  if (now >= r->win_start) {
    r->win_bytes += n;' \
  '  if (1) {
    r->win_bytes += n;'

plant session-sock-h1-write-clock-off src/http/ws_session.c testWs_session_timers \
  'WsSessionTimers.OutputThePeerDoesNotTakeEndsTheWebSocketAfterTheStall @ write-clock-h1' \
  '    ghttp_rate_open_window(&ws->wr, ws->now);
    ws->wr_on = 1;' \
  '    ghttp_rate_open_window(&ws->wr, ws->now);'

plant session-sock-h1-rate-floor-off src/http/ws_session.c testWs_session_timers \
  'WsSessionTimers.AWriteRateBelowTheFloorEndsItBeforeTheStall @ write-rate-floor' \
  '        ws->write_pace.min_bytes_per_second);' \
  '        0);'

plant session-autobahn-close-code-lost src/http/ws_session.c testWs_session_autobahn \
  'WsSessionAutobahn.EveryRuleHolds @ autobahn-deliveries' \
  '    event->code = ws->final_code;' \
  '    event->code = 1006;'

plant session-autobahn-output-hidden src/http/ws_session.c testWs_session_autobahn \
  'WsSessionAutobahn.EveryRuleHolds @ autobahn-output' \
  '  return ghttp_ws_conn_output(ws->c, len);
}

size_t ghttp_ws_session_output_size' \
  '  *len = 0;
  return NULL;
}

size_t ghttp_ws_session_output_size'

plant session-autobahn-lone-octet-dropped src/http/ws_session.c testWs_session_autobahn \
  'WsSessionAutobahn.EveryRuleHolds @ autobahn-pieces' \
  '  run_timers(ws);
  feed_inner(ws, data ? data : (const uint8_t *)"", len, consumed);' \
  '  run_timers(ws);
  if (len == 1) {
    *consumed = 1;
    return GHTTP_OK;
  }
  feed_inner(ws, data ? data : (const uint8_t *)"", len, consumed);'

plant session-unsent-answer-clean src/http/ws_session.c testWs_session_ends \
  'WsSessionEnds.ACloseWhoseAnswerNeverLeftIsNotClean @ session-unsent-answer' \
  '    ws->held.clean = 0;' \
  '    ws->held.clean = 1;'

plant session-reader-not-waited-for-h1 src/http/ws_session.c testWs_session_ends \
  'WsSessionHold.NothingIsDecodedWhileTheReaderIsAway @ hold-reads-on' \
  '    ws->held_app = 1;' \
  '    ws->held_app = 0;'

plant session-hold-runs-clocks src/http/ws_session.c testWs_session_ends \
  'WsSessionHold.ThePeersClocksWaitForTheReader @ hold-stops-clocks' \
  '    ws->held_app = 1;
    freeze(ws);' \
  '    ws->held_app = 1;'

plant session-hold-keeps-the-peers-close src/http/ws_session.c testWs_session_ends \
  'WsSessionHold.ACloseSentMeanwhileLetsThePeersAnswerIn @ hold-keeps-close-out' \
  '    if (discarding(ws) && ws->held_app) {' \
  '    if (0) {'

plant session-close-twice src/http/ws_session.c testWs_session \
  'WsSession.ThePeersCloseIsDeliveredOnceAndAnsweredWithItsCode @ close-twice' \
  '    if (event->type == GHTTP_WS_DELIVERY_CLOSE) {
      ws->final_delivered = 1;
    }
' \
  '    if (event->type == GHTTP_WS_DELIVERY_CLOSE) {
      ws->held_set = !ws->final_delivered;
      ws->final_delivered = 1;
    }
'

plant session-drain-kind-replaced src/http/ws_session.c testWs_session_ends \
  'WsSessionReports.AStopThatRanOutGivesBackTheReasonOfTheDeadlineThatHeld @ report-stopped' \
  '    ws->drain_why = why;
  }' \
  '  }
  ws->drain_why = why;'

plant session-last-end-counted src/http/ws_session.c testWs_session_ends \
  'WsSessionEnds.TheFirstThingThatEndedItIsItsCode @ end-code-first' \
  '  if (ws->end_code == 0) {
    ws->end_code = code;
  }
' \
  '  ws->end_code = code;
'

plant session-ping-unreported src/http/ws_session.c testWs_session_ends \
  'WsSessionReports.APingThatWasDueAndASilentPeerAreToldApart @ report-ping' \
  'tell(ws, GHTTP_WS_REPORT_PING);' \
  '(void)0;'

plant session-idle-unreported src/http/ws_session.c testWs_session_ends \
  'WsSessionReports.APingThatWasDueAndASilentPeerAreToldApart @ report-idle' \
  'tell(ws, GHTTP_WS_REPORT_IDLE);' \
  '(void)0;'

plant session-no-close-unreported src/http/ws_session.c testWs_session_ends \
  'WsSessionReports.APeerThatDoesNotAnswerTheClose @ report-no-close' \
  'tell(ws, GHTTP_WS_REPORT_NO_CLOSE);' \
  '(void)0;'

plant session-slow-frame-unreported src/http/ws_session.c testWs_session_ends \
  'WsSessionReports.AFrameThatTakesTooLong @ report-slow-frame' \
  'tell(ws, GHTTP_WS_REPORT_SLOW_FRAME);' \
  '(void)0;'

plant session-slow-write-unreported src/http/ws_session.c testWs_session_ends \
  'WsSessionReports.OutputThePeerDoesNotTake @ report-slow-write' \
  'tell(ws, GHTTP_WS_REPORT_SLOW_WRITE);' \
  '(void)0;'

plant session-too-big-as-protocol src/http/ws_session.c testWs_session_ends \
  'WsSessionReports.WhatThePeerDidWrongIsToldByItsKind @ report-too-big' \
  'code == GHTTP_WS_CLOSE_MESSAGE_TOO_BIG ' \
  '0 '

plant session-frame-size-untold src/http/ws_conn.c testWs_session_ends \
  'WsSessionReports.WhatThePeerDidWrongIsToldByItsKind @ report-frame-too-big' \
  'return fail_size(c, GHTTP_WS_SIZE_FRAME,' \
  'return fail_size(c, GHTTP_WS_SIZE_NONE,'

plant session-message-size-as-frame src/http/ws_session.c testWs_session_ends \
  'WsSessionReports.WhatThePeerDidWrongIsToldByItsKind @ report-too-big' \
  'detail == GHTTP_WS_SIZE_FRAME && ws->frame_by_message' \
  'detail == GHTTP_WS_SIZE_FRAME && 0'

plant session-fragments-as-message src/http/ws_conn.c testWs_session_ends \
  'WsSessionReports.WhatThePeerDidWrongIsToldByItsKind @ report-fragments' \
  'return fail_size(c, GHTTP_WS_SIZE_FRAGMENTS,' \
  'return fail_size(c, GHTTP_WS_SIZE_MESSAGE,'

plant session-too-many-as-protocol src/http/ws_session.c testWs_session_ends \
  'WsSessionReports.WhatThePeerDidWrongIsToldByItsKind @ report-too-many' \
  'code == GHTTP_WS_CLOSE_POLICY_VIOLATION ' \
  '0 '

plant session-protocol-as-internal src/http/ws_session.c testWs_session_ends \
  'WsSessionReports.WhatThePeerDidWrongIsToldByItsKind @ report-protocol' \
  '                      : GHTTP_WS_REPORT_PROTOCOL);' \
  '                      : GHTTP_WS_REPORT_INTERNAL);'

plant session-codec-memory-as-internal src/http/ws_session.c testWs_session_ends \
  'WsSessionReports.MemoryThatRanOutIsToldAsThat @ report-codec-memory' \
  '        r == GHTTP_ERR_OOM ' \
  '        r == GHTTP_ERR_IO '

plant session-carrier-memory-unreported src/http/ws_session.c testWs_session_ends \
  'WsSessionReports.MemoryThatRanOutIsToldAsThat @ report-carrier-memory' \
  'tell(ws, GHTTP_WS_REPORT_OUT_OF_MEMORY);' \
  '(void)0;'

plant session-input-end-unreported src/http/ws_session.c testWs_session_ends \
  'WsSessionReports.ATransportThatEndedWithNoCloseIsToldAndOneThatEndedAfterItIsNot @ report-input-ended' \
  '    tell(ws, GHTTP_WS_REPORT_PEER_ENDED);
    abort_ws(ws);' \
  '    abort_ws(ws);'

plant session-half-close-unreported src/http/ws_session.c testWs_session_ends \
  'WsSessionReports.ATransportThatEndedWithNoCloseIsToldAndOneThatEndedAfterItIsNot @ report-half-closed' \
  '    tell(ws, GHTTP_WS_REPORT_PEER_ENDED);
    ws->phase' \
  '    ws->phase'

plant session-zero-clock-runs src/http/ws_session.c testWs_session_ends \
  'WsSessionEnds.NoClockRunsWhenNoneIsAskedFor @ zero-clock' \
  '  return ms == 0 ? GHTTP_NO_DEADLINE : ghttp_rate_add_sat(now, ms);' \
  '  return ghttp_rate_add_sat(now, ms);'

plant session-close-time-unchecked src/http/ws_session.c testWs_session_ends \
  'WsSessionEnds.SettingsThatCannotWorkAreRefused @ config-close' \
  '      && p->close_ms != 0 && pace_ok(&p->frame_pace)' \
  '      && pace_ok(&p->frame_pace)'

plant session-room-unbounded src/http/ws_session.c testWs_session_ends \
  'WsSessionEnds.ThereIsRoomUntilTheOutputBoundIsReached @ room-bound' \
  '      && ghttp_ws_conn_output_size(ws->c) < ws->output_max;' \
  '      && ghttp_ws_conn_output_size(ws->c) < SIZE_MAX;'

plant session-client-as-server src/http/ws_session.c testWs_session_client \
  'WsSessionClient.ItMasksWhatItWritesAndTakesNothingMasked @ client-role' \
  'ghttp_ws_conn_create(a, p->role, &l, p->negotiated, &ws->c)' \
  'ghttp_ws_conn_create(a, GHTTP_WS_SERVER, &l, p->negotiated, &ws->c)'

plant session-client-does-not-linger src/http/ws_session.c testWs_session_client \
  'WsSessionClient.AfterTheHandshakeItWaitsForTheServerToClose @ client-lingers' \
  '  if (ws->client && ws->owns_transport) {' \
  '  if (0 && ws->client) {'

plant session-client-lingers-on-a-stream src/http/ws_session.c testWs_session_client \
  'WsSessionClient.OnAStreamOfASharedTransportThereIsNothingToWaitFor @ client-h2-lingers' \
  '  if (ws->client && ws->owns_transport) {' \
  '  if (ws->client) {'

plant session-client-peer-end-unheard src/http/ws_session.c testWs_session_client \
  'WsSessionClient.AfterTheHandshakeItWaitsForTheServerToClose @ client-peer-closed' \
  '    stop_lingering(ws);
  } else if (!is_over(ws)) {
    tell(ws, GHTTP_WS_REPORT_PEER_ENDED);
    abort_ws(ws);' \
  '    (void)0;
  } else if (!is_over(ws)) {
    tell(ws, GHTTP_WS_REPORT_PEER_ENDED);
    abort_ws(ws);'

plant session-client-lingers-for-ever src/http/ws_session.c testWs_session_client \
  'WsSessionClient.AServerThatDoesNotCloseIsWaitedForNoLongerThanTheCloseTime @ client-linger-time' \
  '  if (ws->phase == GHTTP_WS_SESSION_LINGERING && now >= ws->close_at) {' \
  '  if (0 && now >= ws->close_at) {'

plant session-client-stop-unheard src/http/ws_session.c testWs_session_client \
  'WsSessionClient.AStopEndsTheWait @ client-stop-lingering' \
  '    close_for(ws, 1001, "going away");
  } else if (ws->phase == GHTTP_WS_SESSION_LINGERING) {' \
  '    close_for(ws, 1001, "going away");
  } else if (0) {'

plant session-client-control-room-unmasked src/http/ws_session.c testWs_session_client \
  'WsSessionClient.PingsInALoopLeaveRoomForAMaskedPongAndClose @ client-control-room' \
  'ws->client ? 6 : 2' \
  '2'


run_queued

# ---- The verdict: the last thing in this file ------------------------------------
#
# EVERY plant LINE BELONGS ABOVE THIS BLOCK. This is the only place `fail` is
# read, and it ends the script with `exit`: a plant written below it never
# runs, and the count below, of the plant lines in this file against the plants
# that ran, turns the gate red for it.
expected=$(grep -cE '^(plant|replay_plant|hpack_plant) ' "$0")
if [ "$total" -ne "$expected" ]; then
  printf 'check-defects: %s plant lines in %s, %s of them run: a plant below the verdict, or one that did not run\n' \
    "$expected" "$0" "$total" >&2
  fail=1
fi
if [ $((caught + skipped + failed_plants)) -ne "$total" ]; then
  printf 'check-defects: %s plants run, %s caught, %s skipped, %s failed: the counts do not add up\n' \
    "$total" "$caught" "$skipped" "$failed_plants" >&2
  fail=1
fi
if [ $fail -ne 0 ]; then
  printf '\033[0;31mcheck-defects: FAILED (%s plants, %s caught, %s failed)\033[0m\n' \
    "$total" "$caught" "$failed_plants" >&2
  exit 1
fi
if [ $skipped -gt 0 ]; then
  printf 'check-defects: %d plants skipped by GHOTI_PLANT_ONLY; this is not the gate\n' "$skipped"
fi
printf 'check-defects: %s plants run, %s caught by their named test\n' "$total" "$caught"
printf '\033[0;32mEvery planted defect turns the unit tests red.\033[0m\n'
exit 0
