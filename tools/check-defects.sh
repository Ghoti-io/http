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
# Usage (from the library root, by `make check-defects`):
#   tools/check-defects.sh <make> <build-dir> [make arguments...]
# The make arguments (PREFIX=..., CUTIL_PC=...) are passed to every nested make.

set -u

MAKE_CMD="${1:?usage: check-defects.sh <make> <build-dir> [make args]}"
BUILD_DIR="${2:?usage: check-defects.sh <make> <build-dir> [make args]}"
shift 2
# Kept in a variable: inside a function "$@" is the function's own arguments.
MARGS="-j${GHOTI_CHECK_JOBS:-$(n=$(nproc 2>/dev/null || echo 4); [ "$n" -gt 4 ] && n=4; echo "$n")} $*"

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
if ! ( cd "$SCRATCH/control" && "$MAKE_CMD" --no-print-directory test TEST_GATES= $MARGS ) \
    > "$SCRATCH/control.log" 2>&1; then
  printf 'check-defects: the CONTROL (unpatched) copy fails its own tests, so no\n' >&2
  printf 'result below would mean anything. Its log:\n' >&2
  tail -40 "$SCRATCH/control.log" >&2
  exit 1
fi
printf 'check-defects: control passes\n'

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
plant() {
  name=$1 file=$2 exe=$3 expect=$4 old=$5 new=$6
  pattern="FAILED.*$expect"
  case $expect in
    *" @ "*)
      tag="[check: ${expect#* @ }]"
      uses=$(cat "$ROOT"/tests/*.h "$ROOT"/tests/unit/*.cpp | grep -F -c -- "$tag")
      if [ "$uses" -ne 1 ]; then
        printf 'check-defects: %s: %s is in the tests %s times, not once, so a match would not name one assertion\n' \
          "$name" "$tag" "$uses" >&2
        fail=1
        return
      fi
      pattern="\[check: ${expect#* @ }\]"
      ;;
  esac
  dir="$SCRATCH/$name"
  cp -a "$SCRATCH/control" "$dir"
  python3 - "$dir/$file" "$old" "$new" <<'PY'
import sys
path, old, new = sys.argv[1:4]
text = open(path).read()
if text.count(old) != 1:
    sys.stderr.write("anchor matched %d times in %s\n" % (text.count(old), path))
    sys.exit(3)
open(path, "w").write(text.replace(old, new))
PY
  rc=$?
  if [ $rc -ne 0 ]; then
    printf 'check-defects: %s: THE PATCH DID NOT APPLY (stale anchor), nothing was tested\n' "$name" >&2
    fail=1
    return
  fi
  if cmp -s "$ROOT/$file" "$dir/$file"; then
    printf 'check-defects: %s: the patched file equals the original\n' "$name" >&2
    fail=1
    return
  fi
  # A fresh timestamp, so that make rebuilds the object whatever the clock.
  touch "$dir/$file"
  # The control's binaries came along in the copy. A test executable whose path
  # did not match make's rule exactly would be taken as already built and the
  # OLD binary run against nothing patched: a green run that planted nothing.
  # So they are removed, and a path that cannot be built is an error.
  rm -f "$dir/$BUILD_DIR"/apps/test* "$dir/$BUILD_DIR"/apps/*.a \
    "$dir/$BUILD_DIR"/apps/*.so*
  if ( cd "$dir" && "$MAKE_CMD" --no-print-directory test TEST_GATES= \
      TEST_EXECUTABLES="$BUILD_DIR/apps/$exe" $MARGS ) > "$dir.log" 2>&1; then
    printf '\033[0;31mcheck-defects: %s: the tests PASSED with the defect planted\033[0m\n' "$name" >&2
    fail=1
  elif grep -q -- "$pattern" "$dir.log"; then
    printf 'check-defects: %s: caught by %s\n' "$name" "$expect"
  else
    printf '\033[0;31mcheck-defects: %s: the run failed, but not in %s - read %s\033[0m\n' \
      "$name" "$expect" "$dir.log" >&2
    tail -20 "$dir.log" >&2
    trap - EXIT
    fail=1
  fi
}

plant accept-cl-and-te src/http/util.c testParser_request \
  'RequestSmuggling.ContentLengthWithTransferEncodingIsCorrupt' \
  '  if (have_te && have_cl) {
    return GHTTP_ERR_CORRUPT;
  }' \
  '  if (have_te && have_cl) {
    have_cl = false;
  }'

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
  '        GHTTP_Result checked = check_priority_update(c, &f);' \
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

plant hpack-list-limit-exclusive src/http/hpack.c testHpack \
  'HpackLimits.TheHeaderListSizeIsCappedInTheUnitsOfRfc9113Section6_5_2' \
  'cost > d->limits.max_header_list_bytes
          || list_bytes' \
  'cost >= d->limits.max_header_list_bytes
          || list_bytes'

plant h2-stream-table-unordered src/http/h2conn.c testH2conn \
  'H2Streams.AStreamIsFoundAfterOthersHaveClosedAroundIt' \
  '    c->nstreams--;
    memmove(&c->streams[i], &c->streams[i + 1],
        (c->nstreams - i) * sizeof c->streams[0]);' \
  '    c->streams[i] = c->streams[--c->nstreams];'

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
      return counted != GHTTP_OK ? counted : on_rst(c, &f);' \
  '      return on_rst(c, &f);'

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
  'c->stream_n ? (uint64_t)c->stream_n + 1 : 0,' \
  '0,'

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
    gcomp_buffer_t dst = {piece, sizeof(piece), 0};
    gcomp_status_t s = gcomp_encoder_flush(' \
    '  while (fin) {
    gcomp_buffer_t dst = {piece, sizeof(piece), 0};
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
  '  r = queue_frame(c, GHTTP_WS_OP_CLOSE, true, false, body, n, kp, true);
  if (r == GHTTP_OK) {
    c->close_sent = true;' \
  '  r = queue_frame(c, GHTTP_WS_OP_CLOSE, true, false, body, n, kp, false);
  if (r == GHTTP_OK) {
    c->close_sent = true;'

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

plant ws-h2-accept-value-accepted src/http/ws_handshake.c testWs_h2 \
  'WsH2ClientHandshake.EachWayAResponseCanBeWrongIsRefused' \
  '    if (count_fields(h, "sec-websocket-accept") != 0) {' \
  '    if (count_fields(h, "sec-websocket-accept") != 0 && 0) {'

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

# A defect only a fuzz harness's invariant sees: the harness named is replayed
# over its committed corpus (the fuzz-replay gate), which has to abort with the
# invariant named.
replay_plant() {
  name=$1 file=$2 harness=$3 expect=$4 old=$5 new=$6
  dir="$SCRATCH/$name"
  cp -a "$SCRATCH/control" "$dir"
  mkdir -p "$dir/tests/fuzz/corpus"
  cp -a "$ROOT/tests/fuzz/corpus/$harness" "$dir/tests/fuzz/corpus/"
  python3 - "$dir/$file" "$old" "$new" <<'PY'
import sys
path, old, new = sys.argv[1:4]
text = open(path).read()
if text.count(old) != 1:
    sys.stderr.write("anchor matched %d times in %s\n" % (text.count(old), path))
    sys.exit(3)
open(path, "w").write(text.replace(old, new))
PY
  if [ $? -ne 0 ]; then
    printf 'check-defects: %s: THE PATCH DID NOT APPLY (stale anchor), nothing was tested\n' "$name" >&2
    fail=1
    return
  fi
  touch "$dir/$file"
  rm -rf "$dir/$BUILD_DIR"/apps/fuzz-replay "$dir/$BUILD_DIR"/apps/*.a \
    "$dir/$BUILD_DIR"/apps/*.so*
  if ( cd "$dir" && "$MAKE_CMD" --no-print-directory fuzz-replay \
      FUZZ_REPLAY_NAMES="$harness" $MARGS ) > "$dir.log" 2>&1; then
    printf '\033[0;31mcheck-defects: %s: the replay PASSED with the defect planted\033[0m\n' "$name" >&2
    fail=1
  elif grep -q "http invariant broken: $expect" "$dir.log"; then
    printf 'check-defects: %s: caught by the %s replay (%s)\n' "$name" "$harness" "$expect"
  else
    printf '\033[0;31mcheck-defects: %s: the replay failed, but not with "%s" - read %s\033[0m\n' \
      "$name" "$expect" "$dir.log" >&2
    tail -20 "$dir.log" >&2
    trap - EXIT
    fail=1
  fi
}

# Connection credit still held when a stream closes goes back to the
# connection; without it the window shrinks for good. Seen by the h2 harness's
# receive-accounting invariant over the held-credit seeds.
replay_plant h2-closed-stream-keeps-its-held-connection-credit src/http/h2conn.c h2conn \
  'connection receive credit lost or given twice' \
  '    if (held > 0) {
      // Data the application will never consume must not leak window.
      r = credit_connection(c, held);
    }' \
  '    (void)held;'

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

replay_plant authority-host-length-past-the-text src/http/authority.c parse \
  'authority does not read back' \
  '  *out = a;
  return GHTTP_OK;' \
  '  a.host_len++;
  *out = a;
  return GHTTP_OK;'

# The generated HPACK tables are checked against the RFC by a gate of their
# own, not by a unit test: plant a changed Huffman code in a copy and require
# that gate to fail (and to pass on the copy before it).
tdir="$SCRATCH/hpack-table-edit"
cp -a "$SCRATCH/control" "$tdir"
mkdir -p "$tdir/tools/hpack"
if ! ( cd "$tdir" && "$MAKE_CMD" --no-print-directory check-hpack-tables $MARGS ) > "$tdir.ctl.log" 2>&1; then
  printf 'check-defects: check-hpack-tables fails on the unplanted copy; read %s\n' "$tdir.ctl.log" >&2
  tail -5 "$tdir.ctl.log" >&2
  fail=1
else
  python3 - "$tdir/src/http/hpack_tables.c" <<'PY'
import re, sys
p = sys.argv[1]
t = open(p).read()
m = re.search(r'0x[0-9a-f]+', t)
if not m:
    sys.exit(3)
i = m.end() - 1
c = t[i]
t = t[:i] + ('1' if c != '1' else '2') + t[i+1:]
open(p, "w").write(t)
PY
  if [ $? -ne 0 ]; then
    printf 'check-defects: hpack-table-edit: THE PATCH DID NOT APPLY\n' >&2
    fail=1
  elif ( cd "$tdir" && "$MAKE_CMD" --no-print-directory check-hpack-tables $MARGS ) > "$tdir.log" 2>&1; then
    printf '\033[0;31mcheck-defects: hpack-table-edit: check-hpack-tables PASSED with a table entry changed\033[0m\n' >&2
    fail=1
  elif grep -q "is not what tools/hpack/gen_tables.py produces" "$tdir.log"; then
    printf 'check-defects: hpack-table-edit: caught by check-hpack-tables\n'
  else
    printf '\033[0;31mcheck-defects: hpack-table-edit: failed, but not as the gate fails - read %s\033[0m\n' "$tdir.log" >&2
    trap - EXIT
    fail=1
  fi
fi

if [ $fail -ne 0 ]; then
  printf '\033[0;31mcheck-defects: FAILED\033[0m\n' >&2
  exit 1
fi
printf '\033[0;32mEvery planted defect turns the unit tests red.\033[0m\n'
