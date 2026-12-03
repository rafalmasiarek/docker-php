#!/usr/bin/env sh
# generated-by: create-hotfix-pr-from-issue.py
# hotfix-id: apk-upgrade-busybox-1.37.0-r32-busybox-binsh-1.37.0-r32-ssl_client-1.37.0-r32
# hotfix-cves: CVE-2026-140044
# hotfix-packages: busybox-binsh<1.37.0-r32,busybox<1.37.0-r32,ssl_client<1.37.0-r32
set -eu

apk add --no-cache --upgrade 'busybox-binsh>=1.37.0-r32' 'busybox>=1.37.0-r32' 'ssl_client>=1.37.0-r32'
