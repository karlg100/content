# Postfix relay Ansible remediation validation

This standalone test material accompanies a change to the Ansible remediation for `postfix_prevent_unrestricted_relay`. It is kept outside the upstream production-role change. It runs the supplied rendered tasks with real Ansible modules and native Postfix commands inside a disposable Linux container.

## Revisions and environment

- Baseline source: `04f8d853d59fd8ceccffc6dabc87f5ddd5c79566`.
- Candidate production commit: `46e1b96c15b445ff09ee4af2dcfeefc23c1d8446`.
- Rendered candidate SHA-256: `0917d59b20fc4601e5a29d9fe41dd059be17d27a4bd263258273348fbc2e7f3e`.
- Native test system: AlmaLinux 9.9/aarch64; Postfix 3.5.25; Python 3.12.16; Ansible 2.19.5.
- Build products: `rhel8`, `rhel9`, `rhel10`, `ol7`, and `ol8`.
- RHEL STIG equivalents: RHEL-08-040290, RHEL-09-252050, and RHEL-10-200692. Oracle Linux equivalents: OL07-00-040680 and OL08-00-040290.

Baseline evidence reproduced two malformed logical-assignment results, a check-mode false unchanged result, and absent activation. A duplicate-header control case passed: one of five selected baseline cases passed and four failed as expected. In the active fixture, baseline remediation left the untrusted client's RCPT response at 250 with no reload. The final source produced 554 with `Client host rejected` after one real reload. All final checks below passed on the recorded source and rendered-task hashes.

| Validation group | Status |
| --- | --- |
| Five official selected-rule product builds | Passed |
| Project-configured strict Ansible lint and YAML lint | Passed |
| Final source configuration, activation, failure/retry, and file-preservation tests | 28/28 passed |
| Generated RHEL 9 positive control, seven disabled controls, and two package-fact branches | 10/10 passed (controlled package facts) |
| Six RHEL 8/9/10 standard and GUI generated-role slices, ten checks each | 60/60 passed (controlled package facts) |
| Sanitized result summary | [RESULTS.json](RESULTS.json) |

The final source suite passed all 38 scenarios: 28 native configuration/service/failure/file cases and ten generated-task cases with controlled package facts. The additional six role-slice groups are separate generated-task checks.

## Prepare the isolated fixture

Use a disposable container with no host mounts and no published ports. The fixture must have native Postfix, Python, and Ansible installed before running the harness. It overwrites `/etc/postfix/main.cf`, can temporarily remove `master.cf`, and starts/stops the isolated Postfix instance. Do not target a production container or a shared service. The harness performs no package installation.

Install the ComplianceAsCode build dependencies in the host Python environment according to the source checkout's build instructions. Docker CLI access is also required. Substitute the paths and the disposable container name below; the Python and Ansible paths are inside that container.

```sh
export POSTFIX_SOURCE=/path/to/content
export POSTFIX_TESTS=/path/to/validation/postfix-relay
export POSTFIX_OUTPUT=/tmp/stig-test
export POSTFIX_CONTAINER=test-postfix
mkdir -p "$POSTFIX_OUTPUT"
```

Use separate source checkouts and output directories for the baseline and candidate. Verify the source commit before rendering. Do not change a rendered input while a suite is running; the harness freezes input bytes and records their hashes.

## Render the native task fixture

This uses ComplianceAsCode's own Jinja API. It renders this rule's tasks without adding package/control gates; generated-gate coverage is a separate step below.

```sh
PYTHONPATH="$POSTFIX_SOURCE" python3 - "$POSTFIX_SOURCE" "$POSTFIX_OUTPUT/candidate-tasks.yml" <<'PY'
from pathlib import Path
import sys
from ssg.jinja import process_file

source = Path(sys.argv[1])
rule = source / (
    'linux_os/guide/services/mail/postfix_harden_os/postfix_server_cfg/'
    'postfix_server_relay/postfix_prevent_unrestricted_relay/ansible/shared.yml'
)
rendered = process_file(str(rule), {
    'rule_id': 'postfix_prevent_unrestricted_relay',
    'rule_title': 'Prevent Unrestricted Mail Relaying',
    'jinja2_cache_enabled': 'false',
})
Path(sys.argv[2]).write_text(rendered)
PY
```

Render the baseline in a separate process using its own checkout and output path. The baseline regression selection is:

```sh
python3 "$POSTFIX_TESTS/native_suite.py" \
  --container "$POSTFIX_CONTAINER" \
  --tasks /tmp/stig-test-baseline/baseline-tasks.yml \
  --output /tmp/stig-test-baseline/private-results \
  --python /usr/bin/python3.12 \
  --ansible-playbook /opt/postfix-venv/bin/ansible-playbook \
  --confirm-disposable-container --activation \
  --case duplicate_bad_first --case multiline_wrong \
  --case multiline_comments --case correct_header_extra_continuation
```

A nonzero baseline exit is expected. Inspect every failed assertion; an arbitrary environment failure is not evidence of the reported defect.

## Build the generated-task fixture

`build_selected.py` runs the upstream product compiler, rule compiler, platform/template builder, remediation collector, playbook builder, and role-export API. Its output is a selected-rule fixture, not a complete STIG role or SCAP datastream.

```sh
python3 "$POSTFIX_TESTS/build_selected.py" \
  --source "$POSTFIX_SOURCE" --output "$POSTFIX_OUTPUT/build" --product rhel9
```

Repeat with `rhel8`, `rhel10`, `ol7`, and `ol8` to check those build products. Each product output includes `generated-role-playbook.yml` and `generated-gates.json`. Use the gate names from the selected product's JSON; the STIG identifier differs by product.

## Run the full candidate suite

The following example tests the candidate's native behavior and the actual generated RHEL 9 rule gates:

```sh
python3 "$POSTFIX_TESTS/native_suite.py" \
  --container "$POSTFIX_CONTAINER" \
  --tasks "$POSTFIX_OUTPUT/candidate-tasks.yml" \
  --output "$POSTFIX_OUTPUT/private-results" \
  --python /usr/bin/python3.12 \
  --ansible-playbook /opt/postfix-venv/bin/ansible-playbook \
  --confirm-disposable-container \
  --activation --failure-cases --file-preservation-cases \
  --generated-playbook "$POSTFIX_OUTPUT/build/rhel9/generated-role-playbook.yml" \
  --generated-package-fact-fixtures \
  --gate-var DISA_STIG_RHEL_09_252050 \
  --gate-var postfix_prevent_unrestricted_relay \
  --gate-var low_complexity \
  --gate-var low_disruption \
  --gate-var medium_severity \
  --gate-var no_reboot_needed \
  --gate-var restrict_strategy
```

The native cases cover wrong, missing, empty, equivalent-separator, duplicate, and multiline settings; preservation of neighboring configuration; check-mode file/inode preservation; repeat convergence; a stopped service remaining stopped; and active SMTP client restriction enforcement. File tests additionally cover regular-file mode/owner/group, preservation of valid symlinks, creation of a dangling symlink's resolved target, and rollback/retry for both valid and initially dangling links. The dangling-link failure case removes only the newly created target and preserves the original link. Each invocation checks that private staging directories are cleaned.

Activation probes use loopback, originate outside the fixture's trusted networks, and stop at RCPT: no DATA or message submission occurs. Success requires SMTP 554 with `Client host rejected` after one real reload. A transparent wrapper records native `postfix` arguments and executes the real program. Only the explicitly labeled reload-failure case injects a one-shot error before native execution; the retry performs a real reload and SMTP check.

Failure cases distinguish a malformed existing file rejected before mutation, a real native validation failure caused by missing `master.cf`, rollback of existing/new files, and a later successful retry. Restoring disk content after failure does not prove that the earlier runtime state was restored.

## Reproduce the six actual generated-role slices

Use clean checkouts of the six tested generated-role fork commits linked in the sanitized result summary: RHEL 8, 9, and 10, each in standard and GUI variants. Verify each checkout's commit with `git rev-parse HEAD`. Use the recorded commit, since a moving branch may contain later changes.

`extract_role_slice.py` reads the actual role's `tasks/main.yml` and `defaults/main.yml`; it does not regenerate or patch the role. It copies the six top-level tasks tagged `postfix_prevent_unrestricted_relay`, the preceding package-facts task, and the seven control defaults into a standalone playbook. It preserves their task bodies, conditions, and default values. Incompatible task/control counts cause an explicit failure. The extractor prints source-file hashes and gate names.

For an isolated RHEL 9 standard-role checkout:

```sh
export POSTFIX_ROLE=/path/to/generated-role
export POSTFIX_SLICE_OUTPUT=/tmp/stig-test-role-rhel9-standard
mkdir -p "$POSTFIX_SLICE_OUTPUT"
git -C "$POSTFIX_ROLE" rev-parse HEAD
python3 "$POSTFIX_TESTS/extract_role_slice.py" \
  --role "$POSTFIX_ROLE" --output "$POSTFIX_SLICE_OUTPUT/role-slice.yml"
python3 "$POSTFIX_TESTS/native_suite.py" \
  --container "$POSTFIX_CONTAINER" \
  --tasks "$POSTFIX_OUTPUT/candidate-tasks.yml" \
  --output "$POSTFIX_SLICE_OUTPUT/private-results" \
  --python /usr/bin/python3.12 \
  --ansible-playbook /opt/postfix-venv/bin/ansible-playbook \
  --confirm-disposable-container --skip-config-cases \
  --generated-playbook "$POSTFIX_SLICE_OUTPUT/role-slice.yml" \
  --generated-package-fact-fixtures \
  --gate-var DISA_STIG_RHEL_09_252050 \
  --gate-var postfix_prevent_unrestricted_relay \
  --gate-var low_complexity \
  --gate-var low_disruption \
  --gate-var medium_severity \
  --gate-var no_reboot_needed \
  --gate-var restrict_strategy
```

Repeat once per tested role commit, using a separate output directory and the corresponding STIG gate:

| Role product | Standard and GUI STIG gate |
| --- | --- |
| RHEL 8 | `DISA_STIG_RHEL_08_040290` |
| RHEL 9 | `DISA_STIG_RHEL_09_252050` |
| RHEL 10 | `DISA_STIG_RHEL_10_200692` |

The other six gate names remain as shown. `--skip-config-cases` limits these runs to the actual generated slice: an enabled positive control, seven disabled gates, and two missing-package-fact branches. They do not rerun the 28 native source cases or execute the whole role. The mandatory `--tasks` input supplies the frozen native fixture for harness setup but is not used to replace any generated task.

Static verification of this extractor against all six independently prepared role fixtures found identical tasks and variable defaults in all six comparisons. The actual role source files were unchanged. This extraction comparison is separate from the runtime gate-test results above.

## What these tests establish

Native task tests execute actual Ansible modules and Postfix 3.5.25 userspace on AlmaLinux 9.9. They establish behavior for that environment and the supplied source hash. `postfix check` checks native structural/filesystem requirements; it is not comprehensive validation of all SMTP-policy values.

Generated tests use the actual generated task conditions with explicit package facts supplied through extra variables because containers lack a kernel package. An all-gates-enabled positive control must first remediate. The suite then turns each of seven controls off and removes each required package fact in turn. These establish guard logic, not real absence of Postfix, a native RHEL kernel, or complete generated-role convergence. Tests against extracted slices from six generated roles likewise establish only the exercised slice behavior.

Five successful product builds and static lint do not establish native service acceptance on all five products. These tests do not constitute full-host, full-role, systemd integration, reboot, or production acceptance. They do not assess the Bash or OVAL remediations, approve additional restriction-list exceptions, or demonstrate unrestricted mail relay on a real system.

Keep raw logs and container inspection data private. Distribute only `native_suite.py`, `build_selected.py`, `extract_role_slice.py`, this document/README, and sanitized summaries. Exclude build output, `__pycache__`, compiled Python files, raw execution logs, and machine inventories.

## Tested generated-role revisions

All six new fork branches are `fix/postfix-relay-ansible-20261215`. Each preserves its prior base history; dependency pins are unchanged. Use these immutable commits for extraction/reproduction.

| Role | Tested commit |
| --- | --- |
| rhel8-standard | [`62cc4b9249f35cdad13fc13e81a4604528921ecb`](https://github.com/karlg100/ansible-role-rhel8-stig/commit/62cc4b9249f35cdad13fc13e81a4604528921ecb) |
| rhel8-gui | [`5ac13613b347b88d0e955092922b96d0da5f681d`](https://github.com/karlg100/ansible-role-rhel8-stig_gui/commit/5ac13613b347b88d0e955092922b96d0da5f681d) |
| rhel9-standard | [`53a8da78b1e59e42fbeb9fc977bfb5769db6dd73`](https://github.com/karlg100/ansible-role-rhel9-stig/commit/53a8da78b1e59e42fbeb9fc977bfb5769db6dd73) |
| rhel9-gui | [`dd8dc6a53bbd31392d55ab76eac84613128332d9`](https://github.com/karlg100/ansible-role-rhel9-stig_gui/commit/dd8dc6a53bbd31392d55ab76eac84613128332d9) |
| rhel10-standard | [`3b9c4e278ea50e2d0b4f029b48040113798f816f`](https://github.com/karlg100/ansible-role-rhel10-stig/commit/3b9c4e278ea50e2d0b4f029b48040113798f816f) |
| rhel10-gui | [`311ba18c211077b9e09bdb7abb4965862348d268`](https://github.com/karlg100/ansible-role-rhel10-stig_gui/commit/311ba18c211077b9e09bdb7abb4965862348d268) |
