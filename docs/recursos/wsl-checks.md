# Dependency and model checks on WSL 2

## Check the defensive registry

From the repository root, use Bash to list the five optional tools and check which commands are on your `PATH`.

```bash
source auto-scanner/tools/registry.sh
search_by_category defensive
check_defensive_tools
```

`check_defensive_tools` reports each command and returns `1` if any are missing. It does not install or run the tools. The registry uses `unrated` for these tasks because they have no assigned risk score.

## Functional tests

On December 17, 2026, we looked up each command in the registry and ran it on **Ubuntu 26.04 LTS under WSL 2** (x86-64). Each check used a small local example. OSV-Scanner also queried public package metadata.

| Tool and version        | Observed result                                                                             |
| ----------------------- | ------------------------------------------------------------------------------------------- |
| OpenSSF Scorecard 5.7.0 | The local License check scored 9 with an Apache 2.0 file and 0 without it.                  |
| Trivy 0.77.0            | The CycloneDX 1.7 inventory matched both package names and versions in the sample lockfile. |
| OSV-Scanner 2.8.0       | The license summary for `is-number@7.0.0` matched npm’s MIT entry.                          |
| ModelScan 0.8.8         | With NumPy 1.26.4, it scanned `weights.npy`, skipped `notes.txt` and reported no errors.    |
| Promptfoo 0.128.0       | The local echo provider passed both valid responses and rejected the wrong field type.      |

**Why Promptfoo shows one failure.** On Node.js 24.24.0, both samples passed a JSON schema that required an integer `count`. In the second run, replacing `2` with `"dos"` caused exactly one rejection and exit code `100`, as expected. The other sample still passed. The echo provider used no external model.

<details>
<summary>View the WSL 2 terminal results for all five tools</summary>

![Ubuntu on WSL 2 showing results for all five tools, including the expected Promptfoo rejection](images/wsl-checks.png)

</details>

## ModelScan and NumPy compatibility

With NumPy 2.5.5 and Python 3.12.16, ModelScan 0.8.8 exited with code `3` before it could scan `weights.npy`. The report showed zero scanned files.

```text
module 'numpy.lib.format' has no attribute '_check_version'
```

Pinning **NumPy 1.26.4** in a separate environment let ModelScan read the same file. Both environments used the same Python and ModelScan versions.

### Reproduce the working setup

In a new, empty WSL directory with `uv` available, create an isolated environment and generate a small numeric array.

```bash
uv venv --python 3.12 .venv-modelscan
uv pip install --python .venv-modelscan/bin/python modelscan==0.8.8 numpy==1.26.4
.venv-modelscan/bin/python -c 'import numpy as np; np.save("weights.npy", np.eye(2), allow_pickle=False)'
.venv-modelscan/bin/modelscan -p weights.npy -r json -o result.json --show-skipped
```

Check `result.json` for `weights.npy` in `summary.scanned.scanned_files`, an empty `errors` array and zero skipped files. A report with zero issues can still mean that ModelScan never read the file.

![WSL 2 comparison showing the NumPy 2.5.5 error and the successful scan of weights.npy with NumPy 1.26.4](images/wsl-modelscan.png)
