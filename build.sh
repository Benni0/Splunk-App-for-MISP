#! /bin/bash
set -euo pipefail

# remove the copied files even if the build fails
trap 'rm -f ./package/README.txt ./package/LICENSE.txt' EXIT

cp README.md ./package/README.txt
cp LICENSE.txt ./package/
ucc-gen build
slim package output/TA_misp
