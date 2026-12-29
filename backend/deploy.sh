#!/usr/bin/env bash
# One command from laptop to production: test, build, upload over FTPS, migrate, verify.
#
#   ./deploy.sh              full deploy
#   ./deploy.sh --dry-run    show what would be uploaded, change nothing
#   ./deploy.sh --skip-tests
#
# Remote layout (the FTP user lands in the account root, the domain serves <domain>/public):
#   <domain>/public/        web root: api/, assets/, the portal pages
#   <domain>/src, vendor/, migrations/, bin/, secrets.yml   one level ABOVE public, never reachable by URL
set -euo pipefail
cd "$(dirname "$0")"

DRY=0 TESTS=1
for a in "$@"; do
  case "$a" in
    --dry-run) DRY=1 ;;
    --skip-tests) TESTS=0 ;;
    -h|--help) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $a" >&2; exit 2 ;;
  esac
done

step() { printf '\n\033[1;34m▸ %s\033[0m\n' "$*"; }
ok()   { printf '  \033[32m✓\033[0m %s\n' "$*"; }
die()  { printf '  \033[31m✗ %s\033[0m\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null || die "$1 is required ($2)"; }
secret() { php bin/secret.php "$1"; }   # secrets.yml is the single source of truth

need php "brew install php"; need composer "brew install composer"; need lftp "brew install lftp"; need rsync "brew install rsync"; need curl "curl"
[[ -f secrets.yml ]] || die "secrets.yml missing"
SERVICE_KEY=$(secret production.service_key)
[[ ${#SERVICE_KEY} -ge 32 ]] || die "secrets.yml has no production.service_key (php -r 'echo bin2hex(random_bytes(24));')"
[[ -n "$(secret production.admin_password_hash)" ]] || die "production.admin_password_hash is empty — the portal would have no admin. Generate one: docker compose exec web php -r \"echo password_hash('your-password', PASSWORD_DEFAULT);\""
[[ "$(secret app.environment)" != "local" ]] || die "app.environment is 'local' — dev-login.php would be a passwordless admin on the live server"
[[ -n "$(secret app.encryption_key)" ]] || die "app.encryption_key is empty — the CSRF key must be a secret. Generate one: php -r \"echo 'base64:' . base64_encode(random_bytes(32));\""
[[ -d vendor ]] || composer install --no-interaction --quiet
# composer.json edited since the lock was written: refresh the hash so build/ installs warning-free
if [[ composer.json -nt composer.lock ]]; then composer update --lock --no-interaction --quiet; fi

BASE_URL=$(secret app.base_url); BASE_URL=${BASE_URL%/}
DOMAIN=${BASE_URL#*://}; DOMAIN=${DOMAIN%%/*}
FTP_HOST=$(secret ftp.host); FTP_USER=$(secret ftp.user); FTP_ROOT=$(secret ftp.remote_path)
REMOTE="${FTP_ROOT%/}/$DOMAIN"

if (( TESTS )); then
  step "Tests"
  if out=$(./test.sh 2>&1); then ok "phpunit + smoke passed"; else echo "$out" | tail -30; die "tests failed, nothing deployed"; fi
fi

step "Build → build/"
mkdir -p build
# Keep build/vendor between runs so unchanged dependencies keep their mtime and are not re-uploaded.
rsync -a --delete --exclude vendor --exclude .DS_Store \
  --include '/public/***' --include '/src/***' --include '/migrations/***' --include '/bin/***' \
  --include '/composer.json' --include '/composer.lock' --include '/secrets.yml' --exclude '*' ./ build/
(cd build && composer install --no-dev --optimize-autoloader --no-interaction --quiet)
ok "production vendor (no dev tools)"

# Guard rails: nothing secret may end up under public/.
if find build/public \( -name 'secrets*' -o -name '*.yml' -o -name '.env*' -o -name '*.sql' \) | grep -q .; then
  die "secret-looking file inside build/public"
fi
[[ -f build/secrets.yml ]] || die "secrets.yml not staged"
chmod 600 build/secrets.yml
ok "secrets.yml sits above public/"

LFTP_RC=$(mktemp); chmod 600 "$LFTP_RC"; trap 'rm -f "$LFTP_RC"' EXIT   # password never appears in ps
{
  echo "set ftp:ssl-force true; set ftp:ssl-protect-data true; set ssl:verify-certificate yes"
  echo "set net:max-retries 3; set net:timeout 20"
  echo "open -u $FTP_USER,$(secret ftp.password) $FTP_HOST"
  # --delete keeps the server identical to the build; logs are never touched.
  echo "mirror --reverse --delete --parallel=4 $( ((DRY)) && echo --dry-run ) \
--exclude-glob .DS_Store --exclude-glob 'composer.*' --exclude-glob 'logs/*' build $REMOTE"
  # lftp uploads everything owner-only (750); the web-server layer on shared hosting
  # runs as a different user and then denies everything ("unable to read htaccess").
  # Open up public/ the way shared hosting expects; secrets.yml stays 600 - PHP reads
  # it as the FTP account.
  ((DRY)) || { echo "chmod -R 755 $REMOTE/public"; echo "chmod 600 $REMOTE/secrets.yml"; }
  echo "bye"
} > "$LFTP_RC"

step "Upload → ftps://$FTP_HOST$REMOTE $( ((DRY)) && echo '(dry run)')"
# lftp can echo ftp://user:password@host URLs (dry run does); never let those reach the terminal.
set +e
lftp -f "$LFTP_RC" 2>&1 | sed -E 's#ftp://[^@ ]*@[^/ ]+#ftp://***#g' | { grep -vE '^(Total|Transferring)' || true; } | sed 's/^/  /'
upload_rc=${PIPESTATUS[0]}
set -e
(( upload_rc == 0 )) || die "upload failed (lftp exit $upload_rc)"
((DRY)) && { echo; ok "dry run done"; exit 0; }
ok "uploaded"

step "Migrate"
# The service key acts as the admin; device tokens may never migrate or reach admin endpoints.
api() { printf 'X-API-Key: %s\n' "$SERVICE_KEY" | curl -fsS --max-time 60 -H @- "$@"; }
api -X POST "$BASE_URL/api/v1/admin/migrate" | sed 's/^/  /'; echo
ok "database up to date"
printf '  alert evaluation: '; api -X POST "$BASE_URL/api/v1/admin/evaluate" || printf 'skipped'; echo

step "Verify"
code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
[[ $(printf 'X-API-Key: %s\n' "$SERVICE_KEY" | code -H @- "$BASE_URL/api/v1/health") == 200 ]] && ok "API health answers with the key" || die "health check failed"
[[ $(code "$BASE_URL/api/v1/health") == 401 ]] && ok "health refuses anonymous callers" || die "health is anonymous!"
HEALTH=$(api "$BASE_URL/api/v1/health")
VER=$(php -r 'echo json_decode($argv[1])->version;' "$HEALTH")
[[ -n "$VER" ]] && ok "version $VER is served" || die "health payload has no version"
[[ $(code "$BASE_URL/api/v1/admin/devices") == 401 ]] && ok "admin endpoints refuse anonymous callers" || die "admin endpoint answered without auth!"
[[ $(code "$BASE_URL/secrets.yml") =~ ^(403|404)$ ]] && ok "secrets.yml is not served" || die "secrets.yml is reachable over HTTP!"
[[ $(code "$BASE_URL/") == 302 ]] && ok "portal redirects to sign-in" || die "portal is reachable without login!"
[[ $(code "$BASE_URL/login.php") == 200 ]] && ok "login page answers" || die "login page not reachable"
DEVLOGIN=$(curl -s -D - -o /dev/null --max-time 30 "$BASE_URL/dev-login.php" | tr -d '\r')
[[ $(head -n 1 <<< "$DEVLOGIN") =~ ^HTTP/[0-9.]+[[:space:]]302 ]] \
  && grep -qi '^location: /login\.php?error=disabled$' <<< "$DEVLOGIN" \
  && ! grep -qi '^set-cookie:' <<< "$DEVLOGIN" \
  && ok "dev-login is disabled" || die "dev-login answers on the live site!"
# No device round trip here on purpose: provisioning in production leaves clutter in the
# registry. The pipeline is proven by the local smoke test and the PHPUnit suite instead;
# the remote verify stays read-only.
[[ $(code "http://$DOMAIN/") == 301 ]] && ok "http redirects to https" || die "http is not redirected to https"
printf '\n\033[1;32mDeployed.\033[0m\n'