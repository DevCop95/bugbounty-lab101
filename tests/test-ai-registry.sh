#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
# shellcheck source=auto-scanner/tools/registry.sh
source auto-scanner/tools/registry.sh >/dev/null

declare -A expected=(
    [garak]=vulnerability_scan
    [agentic_security]=red_team
    [agentic-radar]=workflow_scan
    [snyk-agent-scan]=server_scan
    [spikee]=prompt_injection
)

listing=$(search_by_category ai-offensive)
[[ ${#TOOLS_AI_OFFENSIVE[@]} -eq ${#expected[@]} ]]
for name in "${!expected[@]}"; do
    IFS='|' read -r category kind action label rating url <<< "${TOOLS_AI_OFFENSIVE[$name]}"
    [[ $category == ai-offensive && $action == "${expected[$name]}" ]]
    [[ -n $kind && -n $label && $rating == unrated && $url == https://github.com/* ]]
    [[ $listing == *"  $name: $kind | $action |"* ]]
    [[ $(search_by_function "$action") == *"  $name [ai-offensive]:"* ]]
done
echo "PASS: all five entries match their category and function"

# Stand-ins fail if executed. The availability check should only look them up.
bin=$(mktemp -d)
trap 'rm -f "$bin"/*; rmdir "$bin"' EXIT
for name in "${!expected[@]}"; do
    ln -s /bin/false "$bin/$name"
done
installed=$(PATH="$bin" check_ai_tools)
for name in "${!expected[@]}"; do
    [[ $installed == *"$name: INSTALLED"* ]]
done
echo "PASS: availability check works without running the tools"

rm "$bin/garak"
status=0
partial=$(PATH="$bin" check_ai_tools) || status=$?
[[ $status -eq 1 && $partial == *"garak: NOT INSTALLED"* ]]
[[ $partial == *"spikee: INSTALLED"* ]]
echo "PASS: one missing tool returns 1 and leaves the others visible"

# The catalog must not leak into the counting registries (catalog-only, like defensive).
all=$(check_all_tools)
for name in "${!expected[@]}"; do
    [[ $all != *"$name"* ]]
done
echo "PASS: ai-offensive stays out of check_all_tools"
