#!/usr/bin/env sh
# generated-by: create-hotfix-pr-from-issue.py
# hotfix-id: apk-upgrade-busybox-1.38.0-r13-busybox-binsh-1.38.0-r13-ssl_client-1.38.0-r13
# hotfix-cves: CVE-2026-38755
# hotfix-packages: busybox-binsh<1.38.0-r13,busybox<1.38.0-r13,ssl_client<1.38.0-r13
set -eu

apk add --no-cache --upgrade 'busybox-binsh>=1.38.0-r13' 'busybox>=1.38.0-r13' 'ssl_client>=1.38.0-r13'
