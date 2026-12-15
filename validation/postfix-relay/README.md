# Standalone Postfix relay remediation tests

See [TESTING.md](TESTING.md) for exact source revisions, reproduction commands, validation results, and limits. This separate test branch is not part of the production source PR. Raw execution logs and environment inventories are excluded.

# Postfix relay remediation behavioral checks

`native_suite.py` consumes actual task YAML rendered by ComplianceAsCode's
build/Jinja API. It does not contain a copied remediation implementation.
It runs real Ansible modules, `postconf`, and Postfix inside a disposable Linux
container without host mounts or published ports. Python, Ansible, and Postfix
must already be installed there; the harness does not install packages.

Example (substitute an isolated test container and local rendered-task path):

```sh
python3 native_suite.py --container <test-container> \
  --tasks <rendered-tasks.yml> --output <private-log-directory> \
  --python /usr/bin/python3 \
  --ansible-playbook /usr/local/bin/ansible-playbook \
  --confirm-disposable-container --activation
```

The cases cover wrong/missing/empty configuration, equivalent separators,
ordered and extra restrictions, duplicates with a correct final value,
multiline assignments, comments and blank lines, preservation of adjacent
settings, check-mode prediction without file/inode changes, and repeat
convergence. Multiple already-canonical assignments are intentionally accepted.

The activation case starts a real isolated Postfix instance, sends SMTP commands
only through loopback (no DATA and no message submission), checks an untrusted
loopback-source client's initial acceptance, applies remediation, and requires
rejection after exactly one native reload. It also verifies that stopped-service
cases remain stopped and repeated remediation does not reload. A transparent
wrapper records the native `postfix` argv and then execs the real program; the
native command's behavior is not mocked.

The baseline and candidate must be rendered separately from their own sources.
Use different private output directories. Baseline failures are evidence, not a
passing baseline suite. Read every failed assertion and native log rather than
assuming all failures establish the intended defect.

Optional `--generated-playbook` and repeated `--gate-var` arguments exercise
actual generated rule gates set to false. Do not pass a hand-built wrapper and
describe it as generated-role coverage. If no generated playbook is supplied,
gate coverage is explicitly untested. Missing-package applicability additionally
requires a package-absent isolated host and actual generated remediation; this
suite does not uninstall packages from its test container.

When the container lacks a kernel package, `--generated-package-fact-fixtures`
supplies explicit package-fact fixtures through extra variables. A positive
all-gates-enabled case must first remediate, then each false gate and each
missing-package fact must skip. This verifies the real generated guard logic;
it is not evidence from a genuinely package-absent machine. Results record this
distinction and the exact staged rendered-source hashes. Generated tests always
include the positive case to prevent vacuous all-skipped results.

These are selected-rule tests, not whole-role, reboot, or fleet acceptance.
Keep raw execution output and container inspection data private. Publish only
the sanitized harness, summarized results, exact tool versions and relevant
acceptance limits.

`--failure-cases` additionally checks malformed main.cf rejection before any
write, a real native validation failure caused by missing master.cf, rollback of
both a replaced and a newly created main.cf, and recovery on a later run. The
reload-failure case injects one exit code before invoking the native reload;
it is explicitly fault injection, followed by a real reload and native SMTP
acceptance check on retry. It does not claim to reproduce a particular service
failure in production. `--skip-config-cases` can isolate these checks while a
candidate is being corrected; final results should cover the full suite.

`--file-preservation-cases` adds a mode-0640 configuration owned by root and the
Postfix group, a configuration symlink to a maintained file, and native validation
failure with that symlink. Two additional cases cover creation through a dangling
symlink and rollback that removes only its newly created target before retry.
Successful updates and rollback must preserve mode,
owner, group, the symlink itself and its destination. Check mode must leave all
file and link metadata unchanged. Every Ansible invocation also checks that no
new private staging directory remains, including failed invocations.
