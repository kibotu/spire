<?php
declare(strict_types=1);

// Writes secrets.yml from the sample with fresh random keys, unless there is one already.
// run.sh and run.ps1 call it. No dependencies, because it runs before they are installed.

$dir = dirname(__DIR__);
$out = @fopen("$dir/secrets.yml", 'x'); // x: never overwrite
if ($out === false) {
    fwrite(STDERR, "secrets.yml is already there (or this folder is read-only). Left alone.\n");
    exit(1);
}
fwrite($out, strtr((string)file_get_contents("$dir/secrets.yml.sample"), [
    'api_key: ""' => 'api_key: ' . bin2hex(random_bytes(24)),
    'service_key: ""' => 'service_key: ' . bin2hex(random_bytes(24)),
    'base64:CHANGE-ME' => 'base64:' . base64_encode(random_bytes(32)),
]));
echo "wrote secrets.yml with fresh keys\n";
