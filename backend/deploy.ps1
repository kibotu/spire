# One command from laptop to production: test, build, upload over FTPS, migrate, verify.
# PowerShell port of deploy.sh. Two differences: secrets are read through the docker
# mirror (docker compose exec web php bin/secret.php, local overlay switched off) and
# the production vendor is built by a throwaway composer container - neither needs a
# local php or composer. lftp does the FTPS upload (choco install lftp).
#
#   .\deploy.ps1              full deploy
#   .\deploy.ps1 --dry-run    show what would be uploaded, change nothing
#   .\deploy.ps1 --skip-tests
#
# Remote layout (the FTP user lands in the account root, the domain serves <domain>/public):
#   <domain>/public/        web root: api/, assets/, the portal pages
#   <domain>/src, vendor/, migrations/, bin/, secrets.yml   one level ABOVE public, never reachable by URL

Set-Location $PSScriptRoot

function step { param($msg) Write-Host ''; Write-Host ">> $msg" -ForegroundColor Blue }
function ok   { param($msg) Write-Host "  [ok]  $msg" -ForegroundColor Green }
function die  { param($msg) Write-Host "  [FAIL] $msg" -ForegroundColor Red; exit 1 }
function need { param($tool, $how) if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) { die "$tool is required ($how)" } }
function code { curl.exe -s -o NUL -w '%{http_code}' $args }
# The key goes in over stdin (-H @-): never in the process command line.
function api  { param($method, $url, $key) ('X-API-Key: ' + $key) | curl.exe -fsS --max-time 60 -H '@-' -X $method $url }
function secret { param($path)
    # SPIRE_ENV= (empty) turns the local overlay off: a deploy always uses production values.
    $v = (docker compose exec -T -e SPIRE_ENV= web php bin/secret.php $path) | Select-Object -First 1
    if ($LASTEXITCODE -ne 0 -or -not $v) { die "secrets.yml has no $path" }
    return $v.Trim()
}

$dry = $false
$runTests = $true
foreach ($a in $args) {
    switch ($a) {
        '--dry-run'    { $dry = $true }
        '--skip-tests' { $runTests = $false }
        { $_ -in '-h', '--help' } {
            Write-Host @'
One command from laptop to production: test, build, upload over FTPS, migrate, verify.

  .\deploy.ps1              full deploy
  .\deploy.ps1 --dry-run    show what would be uploaded, change nothing
  .\deploy.ps1 --skip-tests

Remote layout (the FTP user lands in the account root, the domain serves <domain>/public):
  <domain>/public/        web root: api/, assets/, the portal pages
  <domain>/src, vendor/, migrations/, bin/, secrets.yml   one level ABOVE public, never reachable by URL
'@
            exit 0
        }
        default { Write-Host "unknown option: $a" -ForegroundColor Red; exit 2 }
    }
}

need lftp 'choco install lftp'
need curl.exe 'it ships with Windows 10 and later'
need docker 'Docker Desktop'
if (-not (Test-Path secrets.yml)) { die 'secrets.yml missing' }

# The mirror doubles as the secrets reader; make sure it is up before anything else.
if (-not (Test-Path vendor)) {
    docker run --rm -v "$($PWD.Path):/app" -w /app composer:2 install --no-interaction | Out-Null
    if ($LASTEXITCODE -ne 0) { die 'composer install failed' }
}
# composer.json edited since the lock was written: refresh the hash so build/ installs warning-free
if ((Get-Item composer.json).LastWriteTime -gt (Get-Item composer.lock).LastWriteTime) {
    docker run --rm -v "$($PWD.Path):/app" -w /app composer:2 update --lock --no-interaction | Out-Null
    if ($LASTEXITCODE -ne 0) { die 'lock refresh failed (composer update --lock)' }
}
docker compose up -d --wait | Out-Null
if ($LASTEXITCODE -ne 0) { die 'the docker mirror did not start (is Docker Desktop running?)' }
$serviceKey = secret production.service_key
if ($serviceKey.Length -lt 32) { die "secrets.yml has no production.service_key (php -r 'echo bin2hex(random_bytes(24));')" }
$adminHash = secret production.admin_password_hash
if (-not $adminHash) { die "production.admin_password_hash is empty - the portal would have no admin. Generate one: docker compose exec web php -r `"echo password_hash('your-password', PASSWORD_DEFAULT);`"" }
$appEnv = secret app.environment
if ($appEnv -eq 'local') { die "app.environment is 'local' - dev-login.php would be a passwordless admin on the live server" }
# The helper dies when the key is missing, empty or undecodable (e.g. the sample's CHANGE-ME).
secret app.encryption_key | Out-Null

if ($runTests) {
    step 'Tests'
    .\test.ps1
    if ($LASTEXITCODE -ne 0) { die 'tests failed, nothing deployed' }
    ok 'phpunit + smoke passed'
}

step 'Build -> build/'
if (-not (Test-Path build)) { New-Item -ItemType Directory build | Out-Null }
# Keep build/vendor between runs so unchanged dependencies are not re-uploaded; refresh everything else.
Get-ChildItem build -Force | Where-Object { $_.Name -ne 'vendor' } | Remove-Item -Recurse -Force
foreach ($d in 'public', 'src', 'migrations', 'bin') { Copy-Item -Recurse -Force $d "build/$d" }
Copy-Item -Force composer.json, composer.lock, secrets.yml build/

# Production vendor (no dev tools), built in a throwaway container - no composer needed on the laptop.
docker run --rm -v "$($PWD.Path)\build:/app" -w /app composer:2 install --no-dev --optimize-autoloader --no-interaction
if ($LASTEXITCODE -ne 0) { die 'composer install failed' }
ok 'production vendor (no dev tools)'

# Guard rails: nothing secret may end up under public/.
$secretish = Get-ChildItem build/public -Recurse -File | Where-Object { $_.Name -like 'secrets*' -or $_.Name -like '*.yml' -or $_.Name -like '.env*' -or $_.Name -like '*.sql' }
if ($secretish) { die 'secret-looking file inside build/public' }
if (-not (Test-Path build/secrets.yml)) { die 'secrets.yml not staged' }
ok 'secrets.yml sits above public/'   # the real chmod 600 happens on the server below

$baseUrl = (secret app.base_url) -replace '/$', ''
$domain = ($baseUrl -replace '^[^:]+://', '') -replace '/.*$', ''
$ftpHost = secret ftp.host
$ftpUser = secret ftp.user
$ftpPass = secret ftp.password
$ftpRoot = (secret ftp.remote_path) -replace '/$', ''
$remote = "$ftpRoot/$domain"

$dryNote = ''
if ($dry) { $dryNote = ' (dry run)' }
step "Upload -> ftps://$ftpHost$remote$dryNote"

# The password lives in a script file that is deleted right after (and gitignored), and
# lftp may echo ftp://user:password@host URLs, so every line is masked before it reaches
# the terminal. This lftp build (MSYS2) opens the -f path relative to its own cwd and
# rejects Windows absolute paths - and the cwd cmd hands it follows neither Set-Location
# nor SetCurrentDirectory (verified: cmd kept the shell's launch dir). So write the
# script under $PSScriptRoot and make cmd cd there explicitly before invoking lftp.
#
# choco's lftp also ships with no CA bundle, so `ssl:verify-certificate yes` has nothing
# to verify against and every handshake dies ("unable to get local issuer certificate").
# The bundle is copied next to the script and referenced by bare name: this Cygwin build
# mangles Windows absolute paths in set values, and lftp's cwd is $PSScriptRoot - the
# same place the mirror's relative `build` path resolves from.
$lftpScript = 'spire-deploy-lftp.txt'
$lftpPath = Join-Path $PSScriptRoot $lftpScript
$caCandidates = @(
    $env:SPIRE_LFTP_CA_FILE,
    'C:\Program Files\Git\ucrt64\etc\ssl\certs\ca-bundle.crt',
    'C:\Program Files\Git\mingw64\etc\ssl\certs\ca-bundle.crt',
    'C:\Program Files\Git\etc\pki\ca-trust\extracted\pem\tls-ca-bundle.pem'
) | Where-Object { $_ -and (Test-Path $_) }
if (-not $caCandidates) {
    die 'no CA bundle found for lftp: install Git for Windows, or set SPIRE_LFTP_CA_FILE to a PEM bundle. Verification will not be skipped.'
}
$caDst = Join-Path $PSScriptRoot 'spire-ca.crt'
Copy-Item $caCandidates[0] $caDst -Force

$lines = @(
    'set ftp:ssl-force true; set ftp:ssl-protect-data true; set ssl:verify-certificate yes'
    'set net:max-retries 3; set net:timeout 20'
    'set ssl:ca-file spire-ca.crt'
    "open -u $ftpUser,$ftpPass $ftpHost"
    "mirror --reverse --delete --parallel=4 $(if ($dry) { '--dry-run' }) --exclude-glob .DS_Store --exclude-glob 'composer.*' --exclude-glob 'logs/*' build $remote"
)
if (-not $dry) {
    # lftp uploads everything owner-only (750); the hosting provider's web-server layer runs as a
    # different user than the FTP account, cannot read that, and answers every request
    # with "unable to read htaccess" (403). Open up public/ the way shared hosting
    # expects; PHP still reads secrets.yml as the FTP account, so it stays at 600.
    $lines += "chmod -R 755 $remote/public"
    $lines += "chmod 600 $remote/secrets.yml"
}
$lines += 'bye'
# LF, no BOM: lftp is an MSYS2 program; a \r or BOM would end up inside commands.
[IO.File]::WriteAllText($lftpPath, ($lines -join "`n") + "`n", (New-Object System.Text.UTF8Encoding($false)))

# Bound the upload in a job: lftp has wedged on this connection before (a dead session
# with no error at all), and an unbounded hang here freezes the whole deploy. Ten minutes
# is far beyond any real mirror - a wedge now fails loudly instead, and the scratch files
# are cleaned up either way.
$lftpJob = Start-Job -ScriptBlock {
    param($dir, $script)
    cmd /c "cd /d `"$dir`" && lftp -f `"$script`" 2>&1"
    "LFTP_EXIT:$LASTEXITCODE"
} -ArgumentList $PSScriptRoot, $lftpScript
if (-not (Wait-Job $lftpJob -Timeout 600)) {
    Stop-Job $lftpJob
    Remove-Job $lftpJob -Force
    Remove-Item $lftpPath, $caDst -Force -ErrorAction SilentlyContinue
    die 'lftp hung for 10 minutes and was killed - the FTP session wedged; re-run to retry'
}
$allOut = Receive-Job $lftpJob
Remove-Job $lftpJob -Force
Remove-Item $lftpPath, $caDst -Force -ErrorAction SilentlyContinue

$rcLine = ($allOut | Where-Object { $_ -match '^LFTP_EXIT:' } | Select-Object -First 1)
$rc = if ($rcLine -match '^LFTP_EXIT:(\d+)$') { [int]$Matches[1] } else { -1 }
$allOut | Where-Object { $_ -notmatch '^LFTP_EXIT:' } | ForEach-Object {
    $line = $_ -replace 'ftp://[^@\s]*@[^/\s]*', 'ftp://***'
    if ($line -notmatch '^(Total|Transferring)') { Write-Host "  $line" }
}

if ($rc -ne 0) { die "upload failed (lftp exit $rc)" }
if ($dry) { Write-Host ''; ok 'dry run done'; exit 0 }
ok 'uploaded'

step 'Migrate'
# The service key acts as the admin; device tokens may never migrate or reach admin endpoints.
$migrateOut = api POST "$baseUrl/api/v1/admin/migrate" $serviceKey
if ($LASTEXITCODE -ne 0) { die "migrate failed (curl exit $LASTEXITCODE)" }
$migrateOut | ForEach-Object { Write-Host "  $_" }
Write-Host ''
ok 'database up to date'

Write-Host '  alert evaluation:  ' -NoNewline
$evalOut = api POST "$baseUrl/api/v1/admin/evaluate" $serviceKey
if ($LASTEXITCODE -eq 0) { Write-Host $evalOut } else { Write-Host 'skipped' }
Write-Host ''

step 'Verify'
$healthWithKey = ('X-API-Key: ' + $serviceKey) | curl.exe -s -o NUL -w '%{http_code}' -H '@-' "$baseUrl/api/v1/health"
if ($healthWithKey -ceq '200') { ok 'API health answers with the key' } else { die 'health check failed' }
if ((code "$baseUrl/api/v1/health") -ceq '401') { ok 'health refuses anonymous callers' } else { die 'health is anonymous!' }
$health = (api GET "$baseUrl/api/v1/health" $serviceKey) | ConvertFrom-Json
if ($health.version) { ok "version $($health.version) is served" } else { die 'health payload has no version' }
if ((code "$baseUrl/api/v1/admin/devices") -ceq '401') { ok 'admin endpoints refuse anonymous callers' } else { die 'admin endpoint answered without auth!' }
$secretsCode = code "$baseUrl/secrets.yml"
if ($secretsCode -in '403', '404') { ok 'secrets.yml is not served' } else { die 'secrets.yml is reachable over HTTP!' }
if ((code "$baseUrl/") -ceq '302') { ok 'portal redirects to sign-in' } else { die 'portal is reachable without login!' }
if ((code "$baseUrl/login.php") -ceq '200') { ok 'login page answers' } else { die 'login page not reachable' }
$devLogin = (curl.exe -s -D - -o NUL --max-time 30 "$baseUrl/dev-login.php") -join "`n"
if ($devLogin -match '(?m)^HTTP/\S+\s+302\b' -and $devLogin -match '(?im)^location:\s*/login\.php\?error=disabled\r?$' -and $devLogin -notmatch '(?im)^set-cookie:') {
    ok 'dev-login is disabled'
} else {
    die 'dev-login answers on the live site!'
}

# No device round trip here on purpose: provisioning in production leaves clutter in the
# registry. The pipeline is proven by the local smoke test and the PHPUnit suite instead;
# the remote verify stays read-only.

if ((code "http://$domain/") -ceq '301') { ok 'http redirects to https' } else { die 'http is not redirected to https' }
Write-Host ''
Write-Host 'Deployed.' -ForegroundColor Green