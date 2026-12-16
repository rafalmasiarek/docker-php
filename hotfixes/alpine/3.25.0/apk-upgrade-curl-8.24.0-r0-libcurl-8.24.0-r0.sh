#!/usr/bin/env sh
# generated-by: create-hotfix-pr-from-issue.py
# hotfix-id: apk-upgrade-curl-8.24.0-r0-libcurl-8.24.0-r0
# hotfix-cves: CVE-2026-111480,CVE-2026-111484,CVE-2026-111878,CVE-2026-111952,CVE-2026-111954,CVE-2026-125700
# hotfix-packages: curl<8.24.0-r0,libcurl<8.24.0-r0
set -eu

apk add --no-cache --upgrade 'curl>=8.24.0-r0' 'libcurl>=8.24.0-r0'
