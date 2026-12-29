# Shared jq definitions, prepended to every report's program by bin/spire-agent:
#   cat redact.jq <report>.jq > prog.jq && jq -f prog.jq
#
# Commands and messages leave the device, so obvious secrets must not.
def redact:
    gsub("(?<k>--?(password|passwd|pass|token|secret|api[-_]?key|access[-_]?key)[= ]+)(?<v>'[^']*'|\"[^\"]*\"|\\S+)"; "\(.k)***"; "i")
  | gsub("(?<k>\\b[a-z0-9_]*(password|passwd|token|secret|api_?key)[a-z0-9_]*=)(?<v>'[^']*'|\"[^\"]*\"|\\S+)"; "\(.k)***"; "i")
  | gsub("(?<k>\\b(mysql|mariadb|mysqldump|mariadb-dump)\\b.*? -p)(?<v>\\S+)"; "\(.k)***")
  | gsub("(?<k>://[^/\\s:@]+:)(?<v>[^@\\s]+)@"; "\(.k)***@")
  | gsub("(?<k>(authorization: *)?(bearer|basic) +)(?<v>[A-Za-z0-9._~+/=-]{8,})"; "\(.k)***"; "i");