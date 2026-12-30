# PHPUnit inside the container production is mirrored by, then a smoke test through Apache + .htaccess.
# PowerShell port of test.sh - same checks, no bash.
#   .\test.ps1 [phpunit args, e.g. --filter TrivyTest]
param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$PhpUnitArgs
)

Set-Location $PSScriptRoot

function ok  { param($msg) Write-Host "  ok   $msg" -ForegroundColor Green }
function bad { param($msg) Write-Host "  FAIL $msg" -ForegroundColor Red; exit 1 }
function check { param($got, $want, $msg) if ([string]$got -ceq [string]$want) { ok $msg } else { bad "$msg (got $got, want $want)" } }
function code { curl.exe -s -o NUL -w '%{http_code}' $args }

$base = 'localhost:18081'
$jar = Join-Path $env:TEMP 'spire-test-cookies.txt'
# PS 5.1 strips double quotes from native-command arguments, so the JSON bodies go through files.
$bodyFile = Join-Path $env:TEMP 'spire-test-body.json'
$hbFile = Join-Path $env:TEMP 'spire-test-heartbeat.json'
$scanFile = Join-Path $env:TEMP 'spire-test-scan.json'
trap { Remove-Item $jar, $bodyFile, $hbFile, $scanFile -Force -ErrorAction SilentlyContinue }
Remove-Item $jar, $bodyFile, $hbFile, $scanFile -Force -ErrorAction SilentlyContinue

Write-Host 'local mirror'
& .\run.ps1 6>$null
if ($LASTEXITCODE -ne 0) { bad 'the local mirror did not start (try .\run.ps1)' }

Write-Host 'phpunit'
if ($PhpUnitArgs) { docker compose exec -T web vendor/bin/phpunit $PhpUnitArgs }
else { docker compose exec -T web vendor/bin/phpunit }
if ($LASTEXITCODE -ne 0) { bad 'phpunit failed' }

$apiKey = (docker compose exec -T web php bin/secret.php production.api_key) | Select-Object -First 1
$serviceKey = (docker compose exec -T web php bin/secret.php production.service_key) | Select-Object -First 1
if (-not $serviceKey -or $serviceKey.Length -lt 32) { bad 'secrets.yml is missing production.service_key (48 random hex characters)' }
if (-not $apiKey) { bad 'secrets.yml is missing production.api_key (48 random hex characters)' }

Write-Host "smoke ($base)"
check (code -X POST "$base/api/v1/heartbeat") 401 'heartbeat without a device token'
check (code "$base/secrets.yml") 403 'secrets.yml is denied'
check (code "$base/") 302 'portal gated when signed out'
check (code "$base/login.php") 200 'login page answers'
$loginHtml = (curl.exe -s "$base/login.php") -join "`n"
if ($loginHtml -notmatch 'app\.js') { ok 'the login page loads no portal JS' } else { bad 'the login page loads portal JS' }
$nextHtml = (curl.exe -s "$base/login.php?next=/updates.php") -join "`n"
if ($nextHtml -match 'name="next"') { ok 'the login form keeps where you were going' } else { bad 'the login form dropped next' }
$disabledHtml = (curl.exe -s "$base/login.php?error=disabled") -join "`n"
if ($disabledHtml -match 'Password-less sign-in is off') { ok 'a disabled dev-login says so' } else { bad 'the disabled dev-login message is missing' }
check (code "$base/api/v1/health") 401 'health refuses anonymous callers'
check (code -H "X-API-Key: $apiKey" "$base/api/v1/health") 200 'health answers with the api key'
check (code -X POST -H "X-API-Key: $apiKey" "$base/api/v1/admin/devices") 403 'the read-only api key cannot provision devices'

# The local mirror signs in without a password (dev-login refuses in production).
curl.exe -s -o NUL -c $jar "$base/dev-login.php"

check (code -b $jar "$base/") 200 'portal after dev sign-in'
$dash = (curl.exe -s -b $jar "$base/") -join "`n"
if ($dash -match 'Spire v\d+\.\d+\.\d+') { ok 'the footer carries the version' } else { bad 'the footer does not carry the version' }
if ($dash -match 'app\.js') { ok 'signed-in pages load the portal JS' } else { bad 'signed-in pages do not load portal JS' }
foreach ($page in 'activity', 'updates', 'schedules', 'devices') { check (code -b $jar "$base/$page.php") 200 "the $page page answers" }
check (code -b $jar "$base/assets/d3.min.js") 200 'the vendored d3 is served'
$d3 = (curl.exe -s "$base/assets/d3.min.js") -join "`n"
if ($d3 -match 'v7\.9\.2') { ok 'the vendored d3 carries its pinned version' } else { bad 'the vendored d3 is missing or unpinned' }

'{"name":"smoke"}' | Set-Content -Encoding ASCII -NoNewline $bodyFile
check (code -b $jar -X POST -H 'Content-Type: application/json' --data-binary "@$bodyFile" "$base/api/v1/admin/devices") 403 'session write without CSRF refused'

$csrfLine = Get-Content $jar | Where-Object { $_ -match '(^|\t)spire_csrf\t' } | Select-Object -First 1
if (-not $csrfLine) { bad 'no spire_csrf cookie after sign-in' }
$csrfFields = $csrfLine -split "`t"
$csrf = $csrfFields[[Array]::IndexOf($csrfFields, 'spire_csrf') + 1]

check (code -b $jar -X POST -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' --data-binary "@$bodyFile" "$base/api/v1/admin/devices") 201 'session write with CSRF accepted'
check (code -b $jar -X POST -H "X-CSRF-Token: $csrf" "$base/api/v1/admin/migrate") 403 'a session cannot migrate (service key only)'

# A full device round trip: provision with the service key, report, then revoke.
$prov = curl.exe -s -X POST -H "X-API-Key: $serviceKey" -H 'Content-Type: application/json' --data-binary "@$bodyFile" "$base/api/v1/admin/devices"
$provJson = $prov | ConvertFrom-Json
$devKey = $provJson.device_key
$devToken = $provJson.token
$obs = [DateTime]::UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
"{`"schema_version`":1,`"device_id`":`"$devKey`",`"observed_at`":`"$obs`",`"host`":{`"model`":`"Raspberry Pi 4 Model B Rev 1.4`"}}" | Set-Content -Encoding ASCII -NoNewline $hbFile
check (code -X POST -H "X-Device-Token: $devToken" -H 'Content-Type: application/json' --data-binary "@$hbFile" "$base/api/v1/heartbeat") 200 'device reports with its token'
"{`"schema_version`":1,`"device_id`":`"$devKey`",`"observed_at`":`"$obs`",`"timezone`":`"Etc/UTC`",`"schedules`":[{`"key`":`"cron:/smoke:1`",`"kind`":`"cron`",`"source`":`"/etc/cron.d/smoke`",`"schedule`":`"0 3 * * *`",`"command`":`"/bin/true`",`"run_as`":`"root`"}]}" | Set-Content -Encoding ASCII -NoNewline $bodyFile
check (code -X POST -H "X-Device-Token: $devToken" -H 'Content-Type: application/json' --data-binary "@$bodyFile" "$base/api/v1/schedules") 200 'the device reports its schedules'
$schedPage = (curl.exe -s -b $jar "$base/schedules.php") -join "`n"
if ($schedPage -match 'data-sortable') { ok 'the schedules table can be sorted by column' } else { bad 'the schedules table is not sortable' }
if ($schedPage -match 'data-filters') { ok 'the schedules page has a filter bar' } else { bad 'the schedules page has no filter bar' }
"{`"schema_version`":1,`"device_id`":`"$devKey`",`"observed_at`":`"$obs`",`"scan_id`":`"smoke`",`"status`":`"ok`",`"scanner_version`":`"0.69.0`",`"db_version`":`"2026-12-29`",`"findings`":[]}" | Set-Content -Encoding ASCII -NoNewline $scanFile
check (code -X POST -H "X-Device-Token: $devToken" -H 'Content-Type: application/json' --data-binary "@$scanFile" "$base/api/v1/trivy") 200 'the device reports its scan'
$devPage = (curl.exe -s -b $jar "$base/device.php?d=$devKey") -join "`n"
if ($devPage -match 'Raspberry Pi 4 Model B Rev 1\.4') { ok 'the device page shows the board model' } else { bad 'the device page is missing the board model' }
if ($devPage -match 'Trivy 0\.69\.0 \(database 2026-12-29\)') { ok 'the device page shows the scanner version' } else { bad 'the device page is missing the scanner version' }
check (code -X POST -H 'X-Device-Token: wrong' -H 'Content-Type: application/json' --data-binary "@$hbFile" "$base/api/v1/heartbeat") 401 'a wrong token is refused'
check (code -X POST -H "X-API-Key: $serviceKey" "$base/api/v1/admin/migrate") 200 'service key migrates'
check (code -X POST -H "X-Device-Token: $devToken" "$base/api/v1/admin/migrate") 401 'a device token cannot migrate'
curl.exe -s -o NUL -X DELETE -H "X-API-Key: $serviceKey" "$base/api/v1/admin/devices/$devKey"
check (code -X POST -H "X-Device-Token: $devToken" -H 'Content-Type: application/json' --data-binary "@$hbFile" "$base/api/v1/heartbeat") 401 'a revoked device stops reporting'

# A removed device keeps its page: evidence stays after the device leaves.
check (code -b $jar "$base/device.php?d=$devKey") 200 'a removed device keeps its page'
check (code -b $jar "$base/device.php?d=nope") 404 'an unknown device is a 404'

# Sign out: POST + CSRF; the session dies server-side, not just in the browser.
check (code -b $jar "$base/logout.php") 405 'logout requires POST'
check (code -b $jar -X POST "$base/logout.php") 403 'logout without CSRF refused'
curl.exe -s -o NUL -b $jar -c $jar -X POST --data "csrf=$csrf" "$base/logout.php"
check (code -b $jar "$base/") 302 'the signed-out session is dead server-side'
# Leave no smoke devices behind.
$all = (curl.exe -s -H "X-API-Key: $serviceKey" "$base/api/v1/admin/devices" | ConvertFrom-Json).items
foreach ($d in $all | Where-Object { $_.device_key -match '^smoke(-pi)?-[0-9a-f]{4}$' }) {
    curl.exe -s -o NUL -X DELETE -H "X-API-Key: $serviceKey" "$base/api/v1/admin/devices/$($d.device_key)"
    curl.exe -s -o NUL -X DELETE -H "X-API-Key: $serviceKey" "$base/api/v1/admin/devices/$($d.device_key)/purge"
}
Write-Host '  ok   smoke complete' -ForegroundColor Green
