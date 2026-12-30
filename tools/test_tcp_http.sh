#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIT_DIR="${DIT_DIR:-$ROOT/../Dit}"
BUILD="$ROOT/build"
mkdir -p "$BUILD"

DITC="$DIT_DIR/build/ditc"
if [[ ! -x "$DITC" ]]; then
  mkdir -p "$DIT_DIR/build"
  clang -O3 -Wno-override-module -x ir "$DIT_DIR/compiler/ditc.ll" -o "$DITC"
fi

HARNESS="$BUILD/tcp_http_test.dt"
LL="$BUILD/tcp_http_test.ll"
BIN="$BUILD/tcp_http_test"

# f99(got, expected, id) -> returns 1 on pass, prints failure with id and returns 0 on fail
# 48 concrete assertions covering f70..f74
{
  grep -vE '^\s*(#|$)' "$ROOT/src/shield/ds_tcp_http.dt"
  printf 'f99 iii>i@i ~ = 0 1 #1 S P"FAIL id=" S p 2 S P" got=" S p 0 S P" exp=" S p 1 S P"\\n" #0\n'
  printf 'f0 >v@i S L0 #0'
  # f70 valid TCP transitions (ids 1..9)
  printf ' S L0 + 0 c99 c70 #0 #2 #1 #1'
  printf ' S L0 + 0 c99 c70 #1 #16 #2 #2'
  printf ' S L0 + 0 c99 c70 #2 #16 #2 #3'
  printf ' S L0 + 0 c99 c70 #2 #24 #2 #4'
  printf ' S L0 + 0 c99 c70 #2 #17 #3 #5'
  printf ' S L0 + 0 c99 c70 #3 #16 #0 #6'
  printf ' S L0 + 0 c99 c70 #2 #4 #0 #7'
  printf ' S L0 + 0 c99 c70 #1 #18 #1 #8'
  printf ' S L0 + 0 c99 c70 #0 #4 #0 #9'
  # f70 illegal flag scans & invalid states (ids 10..18)
  printf ' S L0 + 0 c99 c70 #0 #0 #9 #10'
  printf ' S L0 + 0 c99 c70 #0 #3 #9 #11'
  printf ' S L0 + 0 c99 c70 #2 #6 #9 #12'
  printf ' S L0 + 0 c99 c70 #0 #5 #9 #13'
  printf ' S L0 + 0 c99 c70 #2 #9 #9 #14'
  printf ' S L0 + 0 c99 c70 #0 #41 #9 #15'
  printf ' S L0 + 0 c99 c70 #2 #2 #9 #16'
  printf ' S L0 + 0 c99 c70 #2 #8 #9 #17'
  printf ' S L0 + 0 c99 c70 #9 #16 #9 #18'
  # f71 SYN-flood detector (ids 19..26)
  printf ' S L0 + 0 c99 c71 #1000 #10 #10 #1 #19'
  printf ' S L0 + 0 c99 c71 #200 #10 #5 #1 #20'
  printf ' S L0 + 0 c99 c71 #200 #190 #5 #0 #21'
  printf ' S L0 + 0 c99 c71 #10 #5 #1 #0 #22'
  printf ' S L0 + 0 c99 c71 #100 #0 #0 #0 #23'
  printf ' S L0 + 0 c99 c71 #100 #0 - #0 #5 #0 #24'
  printf ' S L0 + 0 c99 c71 #2147483647 #0 #1 #1 #25'
  printf ' S L0 + 0 c99 c71 #2147483647 #2147483647 #100000000 #0 #26'
  # f72 HTTP/1.1 request-line guard (ids 27..33)
  printf ' S L0 + 0 c99 c72 #1 #16 #2048 #1 #27'
  printf ' S L0 + 0 c99 c72 #6 #1 #1024 #1 #28'
  printf ' S L0 + 0 c99 c72 #0 #10 #1024 #0 #29'
  printf ' S L0 + 0 c99 c72 #7 #10 #1024 #0 #30'
  printf ' S L0 + 0 c99 c72 #1 #0 #1024 #0 #31'
  printf ' S L0 + 0 c99 c72 #1 #2049 #2048 #0 #32'
  printf ' S L0 + 0 c99 c72 #1 #1 #0 #0 #33'
  # f73 HTTP body & framing guard (ids 34..39)
  printf ' S L0 + 0 c99 c73 #1 #256 #65536 #1 #34'
  printf ' S L0 + 0 c99 c73 #0 #0 #65536 #1 #35'
  printf ' S L0 + 0 c99 c73 #0 #10 #65536 #0 #36'
  printf ' S L0 + 0 c99 c73 #1 #65537 #65536 #0 #37'
  printf ' S L0 + 0 c99 c73 #1 - #0 #1 #65536 #0 #38'
  printf ' S L0 + 0 c99 c73 #1 #0 - #0 #1 #0 #39'
  # f74 TLS ClientHello record header validator (ids 40..48)
  printf ' S L0 + 0 c99 c74 #22 #3 #3 #512 #1 #40'
  printf ' S L0 + 0 c99 c74 #22 #3 #1 #1 #1 #41'
  printf ' S L0 + 0 c99 c74 #22 #3 #4 #16384 #1 #42'
  printf ' S L0 + 0 c99 c74 #23 #3 #3 #512 #0 #43'
  printf ' S L0 + 0 c99 c74 #22 #2 #3 #512 #0 #44'
  printf ' S L0 + 0 c99 c74 #22 #3 #0 #512 #0 #45'
  printf ' S L0 + 0 c99 c74 #22 #3 #5 #512 #0 #46'
  printf ' S L0 + 0 c99 c74 #22 #3 #3 #0 #0 #47'
  printf ' S L0 + 0 c99 c74 #22 #3 #3 #16385 #0 #48'
  printf ' ~ = 0 #48 P"ok: 48/48 ds_tcp_http assertions passed\\n" S P"FAIL: " S p 0 S P"/48 passed\\n" #0\n'
} > "$HARNESS"

"$DITC" < "$HARNESS" > "$LL"
clang -O1 -Wno-override-module -x ir "$LL" -o "$BIN"
OUT="$("$BIN")"
echo "$OUT"
echo "$OUT" | grep -q "^ok: 48/48"
