-- Trivy reports the names the ecosystem uses: libc6:armhf, @scope/pkg,
-- github.com/owner/module. 80 characters of [A-Za-z0-9._+-] refused those,
-- and a refused scan looks like "never scanned". Match pending updates (120).
ALTER TABLE {p}trivy_findings
    MODIFY package_name VARCHAR(120) NOT NULL;
