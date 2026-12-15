#!/usr/bin/env sh
# generated-by: create-hotfix-pr-from-issue.py
# hotfix-id: apk-upgrade-libcrypto3-3.5.10-r0-libssl3-3.5.10-r0-openssl-3.5.10-r0
# hotfix-cves: CVE-2026-107494,CVE-2026-120666,CVE-2026-121482,CVE-2026-84786
# hotfix-packages: libcrypto3<3.5.10-r0,libssl3<3.5.10-r0,openssl<3.5.10-r0
set -eu

apk add --no-cache --upgrade 'libcrypto3>=3.5.10-r0' 'libssl3>=3.5.10-r0' 'openssl>=3.5.10-r0'
