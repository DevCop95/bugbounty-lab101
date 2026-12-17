#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
# shellcheck source=auto-scanner/tools/registry.sh
source auto-scanner/tools/registry.sh >/dev/null

declare -A expected=(
    [scorecard]=license_file
    [trivy]=sbom
    [osv-scanner]=license_summary
    [modelscan]=model_files
    [promptfoo]=json_schema
)

listing=$(search_by_category defensive)
[[ ${#TOOLS_DEFENSIVE[@]} -eq ${#expected[@]} ]]
for name in "${!expected[@]}"; do
    IFS='|' read -r category kind action label rating url <<< "${TOOLS_DEFENSIVE[$name]}"
    [[ $category == defensive && $action == "${expected[$name]}" ]]
    [[ -n $kind && -n $label && $rating == unrated && $url == https://github.com/* ]]
    [[ $listing == *"  $name: $kind | $action |"* ]]
    [[ $(search_by_function "$action") == *"  $name [defensive]:"* ]]
done
echo "PASS: all five entries match their category and function"

# Stand-ins fail if executed. The availability check should only look them up.
bin=$(mktemp -d)
trap 'rm -f "$bin"/*; rmdir "$bin"' EXIT
for name in "${!expected[@]}"; do
    ln -s /bin/false "$bin/$name"
done
installed=$(PATH="$bin" check_defensive_tools)
for name in "${!expected[@]}"; do
    [[ $installed == *"$name: INSTALLED"* ]]
done
echo "PASS: availability check works without running the tools"

rm "$bin/modelscan"
status=0
partial=$(PATH="$bin" check_defensive_tools) || status=$?
[[ $status -eq 1 && $partial == *"modelscan: NOT INSTALLED"* ]]
[[ $partial == *"scorecard: INSTALLED"* ]]
echo "PASS: one missing tool returns 1 and leaves the others visible"
