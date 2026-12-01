#!/usr/bin/env sh
# generated-by: create-hotfix-pr-from-issue.py
# hotfix-id: apk-upgrade-libcrypto3-3.5.9-r2-libssl3-3.5.9-r2-openssl-3.5.9-r2
# hotfix-cves: CVE-2026-124709
# hotfix-packages: libcrypto3<3.5.9-r2,libssl3<3.5.9-r2,openssl<3.5.9-r2
set -eu

apk add --no-cache --upgrade 'libcrypto3>=3.5.9-r2' 'libssl3>=3.5.9-r2' 'openssl>=3.5.9-r2'
