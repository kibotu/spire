#!/usr/bin/env bash
# Saves the signed-in local portal as plain files, for the public demo page.
# Usage: snapshot-demo.sh http://localhost:18081 _site
set -euo pipefail
base=${1:?} out=${2:?}
jar=$(mktemp); trap 'rm -f "$jar"' EXIT

wget -q -O /dev/null --keep-session-cookies --save-cookies "$jar" "$base/dev-login.php"
# Exit code 8 means some link answered with an error. The check below decides whether that matters.
wget -q -r -l 3 -p -k -E -nH --restrict-file-names=windows --load-cookies "$jar" -P "$out" \
  --reject-regex '/api/|/logout|/login|/dev-login' "$base/" || [ $? = 8 ]
for page in index activity updates schedules devices; do
  [ -s "$out/$page.html" ] || [ -s "$out/$page.php.html" ] || { echo "missing: $page" >&2; exit 1; }
done
ls "$out"/device.php@d=* >/dev/null

# app.js?v=2.0.0 became app.js@v=2.0.0, which a static host would not serve as JavaScript.
for file in "$out"/assets/*@v=*; do mv "$file" "${file%%@v=*}"; done

# What needs the server has nowhere to go here.
note='<p class="muted">A demo with made-up devices. Buttons that change something do nothing here.</p>'
find "$out" -name '*.html' -exec sed -i -E \
  -e 's#(assets/[a-z0-9.]+)(@|%40)v=[^"]+"#\1"#g' -e "s#(href|action)=\"${base}[^\"]*\"#\1=\"\#\"#g" -e 's# data-more="[^"]*"##g' -e "s#<main[^>]*>#&$note#" {} +
echo "$(find "$out" -name '*.html' | wc -l) pages, $(du -sh "$out" | cut -f1)"
