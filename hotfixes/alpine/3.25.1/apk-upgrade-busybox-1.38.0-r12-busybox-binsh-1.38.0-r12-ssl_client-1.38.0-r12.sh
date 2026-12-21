#!/usr/bin/env sh
# generated-by: create-hotfix-pr-from-issue.py
# hotfix-id: apk-upgrade-busybox-1.38.0-r12-busybox-binsh-1.38.0-r12-ssl_client-1.38.0-r12
# hotfix-cves: CVE-2026-124747
# hotfix-packages: busybox-binsh<1.38.0-r12,busybox<1.38.0-r12,ssl_client<1.38.0-r12
set -eu

apk add --no-cache --upgrade 'busybox-binsh>=1.38.0-r12' 'busybox>=1.38.0-r12' 'ssl_client>=1.38.0-r12'
