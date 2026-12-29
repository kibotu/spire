# Shared jq definitions, prepended to every report's program by bin/spire-agent:
#   cat redact.jq <report>.jq > prog.jq && jq -f prog.jq
#
# Commands and messages leave the device, so obvious secrets must not.
def redact:
    gsub("(?<k>--?(password|passwd|pass|token|secret|api[-_]?key|access[-_]?key)[= ]+)(?<v>'[^']*'|\"[^\"]*\"|\\S+)"; "\(.k)***"; "i")
  | gsub("(?<k>\\b[a-z0-9_]*(password|passwd|token|secret|api_?key)[a-z0-9_]*=)(?<v>'[^']*'|\"[^\"]*\"|\\S+)"; "\(.k)***"; "i")
  | gsub("(?<k>\\b(mysql|mariadb|mysqldump|mariadb-dump)\\b.*? -p\\s*)(?<v>'[^']*'|\"[^\"]*\"|\\S+)"; "\(.k)***")
  | gsub("(?<k>\\bsshpass\\b[^|;&]*? -p\\s*)(?<v>'[^']*'|\"[^\"]*\"|\\S+)"; "\(.k)***")
  | gsub("(?<k>\\bcurl\\b[^|;&]*?(?:--user[= ]+|-u\\s*))(?<v>'[^']*'|\"[^\"]*\"|\\S+)"; "\(.k)***")
  | gsub("(?<k>://[^/\\s:@]+:)(?<v>[^@\\s]+)@"; "\(.k)***@")
  | gsub("(?<k>(authorization: *)?(bearer|basic) +)(?<v>[A-Za-z0-9._~+/=-]{8,})"; "\(.k)***"; "i");

# The server caps fields by bytes (strlen), not by characters.
def clip($n):
  if utf8bytelength <= $n then .
  else
    . as $s
    | (explode | reduce .[] as $cp ({k: 0, b: 0};
        ($cp | if . < 128 then 1 elif . < 2048 then 2 elif . < 65536 then 3 else 4 end) as $w
        | if .b + $w <= $n then {k: (.k + 1), b: (.b + $w)} else . end)) as $r
    | $r.k as $k | $s | explode | .[:$k] | implode
  end;

# Bytes one codepoint takes inside tojson (its UTF-8 bytes plus escapes).
def _json_byte_len($cp):
  if $cp == 34 or $cp == 92 then 2
  elif $cp == 8 or $cp == 9 or $cp == 10 or $cp == 12 or $cp == 13 then 2
  elif $cp < 32 or $cp == 127 then 6
  elif $cp < 128 then 1
  elif $cp < 2048 then 2
  elif $cp < 65536 then 3
  else 4 end;

# Clip a string so its JSON encoding (quotes and escapes included) fits $n bytes.
def clip_json($n):
  if (tojson | utf8bytelength) <= $n then .
  else
    . as $s
    | (explode | reduce .[] as $cp ({k: 0, b: 2};
        (_json_byte_len($cp)) as $w
        | if .b + $w <= $n then {k: (.k + 1), b: (.b + $w)} else . end)) as $r
    | $r.k as $k | $s | explode | .[:$k] | implode
  end;
