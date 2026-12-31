#!/usr/bin/env sh
# generated-by: create-hotfix-pr-from-issue.py
# hotfix-id: apk-upgrade-sqlite-libs
# hotfix-cves: CVE-2026-154739,CVE-2026-154740
# hotfix-packages: sqlite-libs<3.54.1-r2
set -eu

apk add --no-cache --upgrade 'sqlite-libs>=3.54.1-r2'
