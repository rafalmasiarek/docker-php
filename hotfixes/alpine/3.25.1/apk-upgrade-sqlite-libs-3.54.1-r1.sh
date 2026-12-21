#!/usr/bin/env sh
# generated-by: create-hotfix-pr-from-issue.py
# hotfix-id: apk-upgrade-sqlite-libs-3.54.1-r1
# hotfix-cves: CVE-2026-119586
# hotfix-packages: sqlite-libs<3.54.1-r1
set -eu

apk add --no-cache --upgrade 'sqlite-libs>=3.54.1-r1'
