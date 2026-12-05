#!/bin/sh
# Checks cache, compression, HTTPS, redirects and security headers on a live site.
# Usage: sh headers.sh https://example.com [path-of-an-asset]
# Self-test: sh headers.sh --self-test
if [ "$1" = "--self-test" ]; then
  # no network: only checks that the script parses and that the host extraction works
  sh -n "$0" || { echo "SELF-TEST headers: FAIL (syntax)"; exit 1; }
  H=$(echo "https://example.com" | sed -E 's#https?://##')
  [ "$H" = "example.com" ] || { echo "SELF-TEST headers: FAIL (host)"; exit 1; }
  echo "SELF-TEST headers: OK"; exit 0
fi
B=${1%/}; A=${2:-}
[ -n "$B" ] || { echo "Usage: sh headers.sh https://example.com [asset-path]" >&2; exit 2; }
echo "== HTML"; curl -sI -H 'Accept-Encoding: br,gzip' "$B/" | grep -i -E '^(HTTP|cache-control|content-encoding|server|x-.*cache.*|strict-transport|content-security|x-content-type|referrer-policy)'
[ -n "$A" ] && { echo "== Asset $A"; curl -sI -H 'Accept-Encoding: br,gzip' "$B$A" | grep -i -E '^(HTTP|cache-control|content-encoding|x-.*cache.*)'; }
H=$(echo "$B" | sed -E 's#https?://##')
echo "== http:// -> https://"; curl -sI "http://$H/" | grep -i -E '^(HTTP|location)'
echo "== www -> non-www"; curl -sI "https://www.$H/" | grep -i -E '^(HTTP|location)'
echo "== real 404"; curl -s -o /dev/null -w '%{http_code}\n' "$B/this-page-does-not-exist-$$"
