#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
command -v gradle >/dev/null || { echo 'Install Gradle 8.7 and Android SDK 35, or use the included GitHub Actions workflow.'; exit 1; }
exec gradle --no-daemon :app:assembleDebug
