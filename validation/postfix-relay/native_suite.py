#!/usr/bin/env python3
"""Exercise an externally rendered remediation in a disposable Linux container.

This harness never installs packages and never edits the checked-out rule.
Supply tasks rendered by ComplianceAsCode's own build/Jinja API.  The native
Postfix commands are real; a transparent exec wrapper only records activation.
Run logs belong in a private directory, not in the distributable test archive.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import time


TARGET = "/etc/postfix/main.cf"
MAINTAINED_TARGET = "/etc/postfix/stig-test-maintained-main.cf"
ROOT = "/tmp/stig-test-postfix-relay"
EXPECTED = ["permit_mynetworks", "reject"]
BASE = """# preserve-before
myhostname = fixture.example.invalid
mydomain = example.invalid
myorigin = $mydomain
mydestination = $myhostname, localhost.$mydomain, localhost
inet_interfaces = loopback-only
inet_protocols = ipv4
mynetworks = 127.0.0.1/32
local_recipient_maps =
smtpd_relay_restrictions = reject_unauth_destination
smtpd_delay_reject = yes
relayhost = [relay.example.invalid]
smtp_helo_name = keep.example.invalid
# preserve-after
"""
NEIGHBOR = """smtpd_recipient_restrictions =
    permit_mynetworks,
    reject_unauth_destination
"""
CASES = {
    "wrong": (BASE + "smtpd_client_restrictions = permit\n", True),
    "missing_parameter": (BASE, True),
    "empty_configuration": ("", True),
    "missing_configuration": (None, True),
    "canonical": (BASE + "smtpd_client_restrictions = permit_mynetworks,reject\n", False),
    "spaces": (BASE + "smtpd_client_restrictions = permit_mynetworks, reject\n", False),
    "tabs_no_comma": (BASE + "smtpd_client_restrictions\t=\tpermit_mynetworks\t reject\n", False),
    "reverse_order": (BASE + "smtpd_client_restrictions = reject,permit_mynetworks\n", True),
    "permissive_prefix": (BASE + "smtpd_client_restrictions = permit,permit_mynetworks,reject\n", True),
    "suffix_not_exact": (BASE + "smtpd_client_restrictions = permit_mynetworks,reject_unauth_destination\n", True),
    "duplicate_bad_first": (BASE + "smtpd_client_restrictions = permit\nsmtpd_client_restrictions = permit_mynetworks,reject\n", True),
    "duplicate_bad_last": (BASE + "smtpd_client_restrictions = permit_mynetworks,reject\nsmtpd_client_restrictions = permit\n", True),
    "duplicate_canonical": (BASE + "smtpd_client_restrictions = permit_mynetworks,reject\nsmtpd_client_restrictions = permit_mynetworks, reject\n", False),
    "multiline_wrong": (BASE + "smtpd_client_restrictions =\n    permit\n" + NEIGHBOR, True),
    "multiline_correct": (BASE + "smtpd_client_restrictions =\n    permit_mynetworks,\n    reject\n" + NEIGHBOR, True),
    "multiline_comments": (BASE + "smtpd_client_restrictions =\n# retained-comment\n\n    permit_mynetworks,\n    permit\n" + NEIGHBOR, True),
    "correct_header_extra_continuation": (BASE + "smtpd_client_restrictions = permit_mynetworks,reject\n    permit\n" + NEIGHBOR, True),
    "duplicate_multiline": (BASE + "smtpd_client_restrictions =\n    permit\nsmtpd_client_restrictions =\n    permit_mynetworks,\n    reject\n" + NEIGHBOR, True),
}


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def tokens(value):
    return re.findall(r"[^,\s]+", value)


def client_rejected(probe):
    return probe["code"] == 554 and "client host rejected" in probe["reply"].lower()


class Suite:
    def __init__(self, args):
        self.args = args
        self.output = Path(args.output).resolve()
        self.output.mkdir(parents=True, exist_ok=True)
        self.sequence = 0
        self.results = []
        self.native_postfix = None
        self.harness_bytes = Path(__file__).read_bytes()
        self.tasks_bytes = Path(args.tasks).read_bytes()
        self.generated_bytes = Path(args.generated_playbook).read_bytes() if args.generated_playbook else None

    def command(self, argv, input_text=None, check=True, label="command"):
        self.sequence += 1
        result = subprocess.run(argv, input=input_text, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=180)
        log = self.output / ("%04d-%s.log" % (self.sequence, label))
        log.write_text(result.stdout + ("\n[stderr]\n" + result.stderr if result.stderr else ""))
        if check and result.returncode:
            raise AssertionError("%s exited %s; inspect %s" % (label, result.returncode, log.name))
        return result

    def execute(self, argv, **kwargs):
        return self.command(["docker", "exec", "-i", self.args.container, *argv], **kwargs)

    def python(self, code, data=None, **kwargs):
        return self.execute([self.args.python, "-c", code],
                            input_text=json.dumps(data) if data is not None else None, **kwargs)

    def put(self, path, content, mode=0o644):
        return self.python("import json,os,pathlib,sys; d=json.load(sys.stdin); "
                           "p=pathlib.Path(d['path']); p.parent.mkdir(parents=True,exist_ok=True); "
                           "p.write_text(d['content']); os.chmod(str(p),d['mode'])",
                           {"path": path, "content": content, "mode": mode}, label="put")

    def snapshot(self):
        code = ("import json,os,pathlib; p=pathlib.Path('/etc/postfix/main.cf'); "
                "s=p.stat() if p.exists() else None; "
                "print(json.dumps({'exists':p.exists(),'content':p.read_text() if s else None,"
                "'inode':s.st_ino if s else None,'mtime_ns':s.st_mtime_ns if s else None,"
                "'mode':s.st_mode if s else None,'uid':s.st_uid if s else None,"
                "'gid':s.st_gid if s else None,'is_symlink':p.is_symlink(),"
                "'link_target':os.readlink(p) if p.is_symlink() else None,"
                "'link_inode':p.lstat().st_ino if p.is_symlink() else None}))")
        return json.loads(self.python(code, label="snapshot").stdout)

    def staging_directories(self):
        return json.loads(self.python(
            "import json,pathlib; print(json.dumps(sorted(str(p) for p in "
            "pathlib.Path('/tmp').glob('postfix-relay-*') if p.is_dir())))",
            label="staging-directories").stdout)

    def native(self, action, check=True):
        return self.execute([self.native_postfix, "-c", "/etc/postfix", action],
                            check=check, label="native-" + action)

    def stop(self):
        status = self.native("status", check=False)
        require(status.returncode in (0, 1), "Unexpected Postfix status result")
        if status.returncode == 0:
            self.native("stop")
            for _ in range(20):
                if self.native("status", check=False).returncode == 1:
                    return
                time.sleep(0.1)
            raise AssertionError("Postfix did not stop")

    def seed(self, content):
        self.stop()
        self.python("from pathlib import Path; p=Path('/etc/postfix/main.cf'); "
                    "p.unlink() if p.is_symlink() else None; "
                    "q=Path('" + MAINTAINED_TARGET + "'); q.unlink() if q.exists() else None",
                    label="clear-owned-link-fixture")
        if content is None:
            self.python("from pathlib import Path; p=Path('/etc/postfix/main.cf'); "
                        "p.unlink() if p.exists() else None", label="remove-main")
        else:
            self.put(TARGET, content)
        self.put(ROOT + "/calls.jsonl", "")

    def calls(self):
        text = self.python("from pathlib import Path; print(Path('" + ROOT +
                           "/calls.jsonl').read_text(),end='')", label="calls").stdout
        return [json.loads(line) for line in text.splitlines() if line]

    def run_play(self, check_mode=False, generated=False, extra=None, expect_failure=False):
        stages_before = self.staging_directories()
        play = ROOT + ("/generated.yml" if generated else "/playbook.json")
        command = [self.args.ansible_playbook, "-i", "localhost,", "-c", "local", play]
        if check_mode:
            command.append("--check")
        if extra:
            command += ["-e", json.dumps(extra)]
        result = self.execute(command, check=False, label="ansible-check" if check_mode else "ansible")
        require(self.staging_directories() == stages_before,
                "Remediation left a new private staging directory behind")
        if expect_failure:
            require(result.returncode != 0, "Expected an explicit Ansible failure")
            return result.returncode
        require(result.returncode == 0, "Ansible failed; inspect latest ansible log")
        matches = re.findall(r"changed=(\d+)", result.stdout)
        require(matches, "Missing Ansible recap")
        return int(matches[-1])

    def policy(self):
        effective = self.execute(["postconf", "-c", "/etc/postfix", "-h",
                                  "smtpd_client_restrictions"], label="effective").stdout.strip()
        require(tokens(effective) == EXPECTED, "Effective restrictions differ: " + repr(effective))
        content = self.snapshot()["content"]
        headers = re.findall(r"(?m)^smtpd_client_restrictions[ \t]*=[ \t]*(.*)$", content)
        require(headers and all(tokens(value) == EXPECTED for value in headers),
                "Some physical assignment is missing or noncompliant")

    def check_case(self, name, original, needs_change):
        self.seed(original)
        before = self.snapshot()
        predicted = self.run_play(check_mode=True)
        require(bool(predicted) == needs_change, "Check-mode changed prediction is wrong")
        require(self.snapshot() == before, "Check mode modified file content/inode/metadata")
        require(not self.calls(), "Check mode executed native validation or activation")
        changed = self.run_play()
        require(bool(changed) == needs_change, "Normal-mode changed result is wrong")
        self.policy()
        after = self.snapshot()
        if not needs_change:
            require(after == before, "Compliant file was rewritten")
        if original and original.startswith(BASE):
            require(BASE in after["content"], "Unrelated base configuration was modified")
        if original and NEIGHBOR in original:
            require(NEIGHBOR in after["content"], "Following logical assignment was modified")
        if original and "# retained-comment" in original:
            require("# retained-comment" in after["content"], "Unrelated comment was lost")
        require(not any(call[-1:] == ["reload"] for call in self.calls()),
                "Stopped Postfix instance was reloaded")
        require(self.native("status", check=False).returncode == 1, "Stopped service was started")
        first_calls = self.calls()
        require(self.run_play() == 0, "Second run reported changes")
        require(self.snapshot() == after, "Second run rewrote configuration")
        require(self.calls() == first_calls, "Second run repeated native validation/activation")
        require(self.run_play(check_mode=True) == 0, "Compliant check mode reported changes")
        require(self.snapshot() == after, "Compliant check mode changed configuration")

    def smtp_probe(self):
        # Local delivery RCPT only: no DATA, message, or outbound network traffic.
        script = """import json,smtplib
s=smtplib.SMTP(source_address=('127.0.0.2',0),timeout=10)
s.connect('127.0.0.1',25)
s.ehlo('probe.example.invalid')
s.mail('sender@example.invalid')
code,text=s.rcpt('postmaster@localhost')
print(json.dumps({'code':code,'reply':text.decode(errors='replace')}))
s.quit()
"""
        return json.loads(self.python(script, label="smtp-probe").stdout)

    def active_case(self):
        self.seed(BASE + "smtpd_client_restrictions = permit\n")
        self.native("check")
        self.native("start")
        before = self.smtp_probe()
        require(before["code"] == 250, "Fixture does not initially permit the untrusted local SMTP probe")
        self.put(ROOT + "/calls.jsonl", "")
        require(self.run_play() > 0, "Active drift was not remediated")
        self.policy()
        require(self.native("status", check=False).returncode == 0, "Active instance stopped")
        reloads = [call for call in self.calls() if call[-1:] == ["reload"]]
        require(all(call[:2] == ["-c", "/etc/postfix"] for call in self.calls()),
                "Native command was not scoped to the edited instance")
        # Reload signals the master asynchronously. Bound the wait for fresh
        # smtpd processes without treating a reload command as activation proof.
        after = self.smtp_probe()
        for _ in range(20):
            if client_rejected(after):
                break
            time.sleep(0.1)
            after = self.smtp_probe()
        (self.output / "smtp-observation.json").write_text(json.dumps(
            {"before": before, "after": after, "reload_count": len(reloads)}, indent=2) + "\n")
        require(len(reloads) == 1, "Expected exactly one real native reload; SMTP observations recorded separately")
        require(client_rejected(after), "Untrusted local SMTP probe was not rejected by the client policy")
        snapshot, calls = self.snapshot(), self.calls()
        require(self.run_play() == 0, "Active second run changed")
        require(self.snapshot() == snapshot and self.calls() == calls,
                "Active second run rewrote or reloaded")
        self.stop()

    def malformed_case(self):
        original = BASE + "THIS IS NOT A MAIN.CF ASSIGNMENT\n"
        self.seed(original)
        before = self.snapshot()
        self.run_play(expect_failure=True)
        require(self.snapshot() == before, "Malformed configuration was changed before the failed read")
        require(not self.calls(), "Malformed configuration reached validation or activation")

    def set_fixture_metadata(self, symlink=False):
        self.python("import grp,os,pathlib; p=pathlib.Path('/etc/postfix/main.cf'); "
                    "os.chmod(p,0o640); os.chown(p,0,grp.getgrnam('postfix').gr_gid); "
                    "target=pathlib.Path('" + MAINTAINED_TARGET + "'); "
                    "p.rename(target) if " + repr(symlink) + " else None; "
                    "p.symlink_to(target.name) if " + repr(symlink) + " else None",
                    label="fixture-metadata")

    def set_dangling_link(self):
        self.python("from pathlib import Path; p=Path('/etc/postfix/main.cf'); "
                    "p.unlink(missing_ok=True); target=Path('" + MAINTAINED_TARGET + "'); "
                    "target.unlink(missing_ok=True); p.symlink_to(target.name)",
                    label="dangling-link-fixture")

    def file_preservation_case(self, symlink=False, dangling=False):
        self.seed(None if dangling else BASE + "smtpd_client_restrictions = permit\n")
        if dangling:
            self.set_dangling_link()
        else:
            self.set_fixture_metadata(symlink)
        before = self.snapshot()
        require(self.run_play(check_mode=True) > 0, "Metadata fixture check mode missed drift")
        require(self.snapshot() == before, "Metadata fixture check mode changed the file or link")
        require(self.run_play() > 0, "Metadata fixture drift was not corrected")
        self.policy()
        after = self.snapshot()
        preserved = ("is_symlink", "link_target", "link_inode")
        if not dangling:
            preserved += ("mode", "uid", "gid")
        for key in preserved:
            require(after[key] == before[key], "Successful correction did not preserve " + key)
        if dangling:
            require(after["exists"] and (after["mode"] & 0o777) == 0o644,
                    "New target of dangling symlink was not created with intended permissions")
        if symlink or dangling:
            target_content = self.python("from pathlib import Path; "
                "print(Path('" + MAINTAINED_TARGET + "').read_text(),end='')",
                label="maintained-target").stdout
            require(target_content == after["content"], "Symlink's maintained target was not corrected")
        require(self.native("status", check=False).returncode == 1, "Metadata correction started Postfix")
        calls = self.calls()
        require(self.run_play() == 0 and self.snapshot() == after and self.calls() == calls,
                "Metadata correction did not converge")

    def missing_master_case(self, main_missing=False, symlink=False, dangling=False):
        original = None if main_missing else BASE + "smtpd_client_restrictions = permit\n"
        self.seed(original)
        if dangling:
            self.set_dangling_link()
        elif not main_missing:
            self.set_fixture_metadata(symlink)
        before = self.snapshot()
        master = self.python("import base64,json,pathlib; p=pathlib.Path('/etc/postfix/master.cf'); "
                             "s=p.stat(); print(json.dumps({'data':base64.b64encode(p.read_bytes()).decode(),"
                             "'mode':s.st_mode&4095,'uid':s.st_uid,'gid':s.st_gid})); p.unlink()",
                             label="remove-master").stdout
        try:
            self.run_play(expect_failure=True)
            after = self.snapshot()
            require(after["exists"] == before["exists"], "Rollback did not restore original file presence")
            for key in ("content", "mode", "uid", "gid", "is_symlink", "link_target", "link_inode"):
                require(after[key] == before[key], "Rollback did not restore " + key)
            calls = self.calls()
            require(any(call[-1:] == ["check"] for call in calls), "Native postfix check was not reached")
            require(not any(call[-1:] == ["reload"] for call in calls), "Reload ran after failed validation")
        finally:
            self.python("import base64,json,os,pathlib,sys; d=json.load(sys.stdin); "
                        "p=pathlib.Path('/etc/postfix/master.cf'); p.write_bytes(base64.b64decode(d['data'])); "
                        "os.chmod(str(p),d['mode']); os.chown(str(p),d['uid'],d['gid'])",
                        json.loads(master), label="restore-master")
        require(self.run_play() > 0, "Retry after repaired master.cf did not converge")
        self.policy()
        if symlink or dangling:
            after_retry = self.snapshot()
            for key in ("is_symlink", "link_target", "link_inode"):
                require(after_retry[key] == before[key], "Successful retry did not preserve " + key)
        require(self.native("status", check=False).returncode == 1, "Retry started stopped Postfix")
        snapshot, calls = self.snapshot(), self.calls()
        require(self.run_play() == 0 and self.snapshot() == snapshot and self.calls() == calls,
                "Retry convergence was not stable")

    def reload_failure_case(self):
        original = BASE + "smtpd_client_restrictions = permit\n"
        self.seed(original)
        self.native("check")
        self.native("start")
        require(self.smtp_probe()["code"] == 250, "Failure fixture initial policy was not permissive")
        before = self.snapshot()
        self.put(ROOT + "/calls.jsonl", "")
        self.put(ROOT + "/fail-reload-once", "injected native-command failure\n")
        try:
            self.run_play(expect_failure=True)
            after_failure = self.snapshot()
            for key in ("exists", "content", "mode", "uid", "gid"):
                require(after_failure[key] == before[key], "Failed reload did not roll back " + key)
            require(self.smtp_probe()["code"] == 250, "Failure fixture did not retain its original live policy")
            require(self.run_play() > 0, "Retry after failed reload did not apply the correction")
            self.policy()
            probe = self.smtp_probe()
            for _ in range(20):
                if client_rejected(probe):
                    break
                time.sleep(0.1)
                probe = self.smtp_probe()
            require(client_rejected(probe), "Retry did not enforce live client restriction")
            reloads = [call for call in self.calls() if call[-1:] == ["reload"]]
            require(len(reloads) == 2, "Expected one injected failed reload and one real retry")
            snapshot, calls = self.snapshot(), self.calls()
            require(self.run_play() == 0 and self.snapshot() == snapshot and self.calls() == calls,
                    "Successful retry did not converge")
        finally:
            self.python("from pathlib import Path; p=Path('" + ROOT +
                        "/fail-reload-once'); p.unlink() if p.exists() else None", label="clear-failure-marker")
            self.stop()

    def setup(self):
        require(self.args.confirm_disposable_container,
                "Explicit disposable-container confirmation is required")
        metadata = json.loads(self.command(["docker", "inspect", self.args.container],
                                          label="container-inspect").stdout)[0]
        require(not metadata.get("Mounts"), "Use a disposable container without host mounts")
        require(not metadata.get("HostConfig", {}).get("PortBindings"),
                "Use a container without published ports")
        self.python("import sys; print(sys.version)", label="python-version")
        self.execute([self.args.ansible_playbook, "--version"], label="ansible-version")
        self.execute(["postconf", "mail_version"], label="postfix-version")
        self.native_postfix = self.execute(["sh", "-c", "command -v postfix"],
                                          label="postfix-path").stdout.strip()
        require(self.native_postfix.startswith("/"), "Missing native Postfix executable")
        # Freeze evidence before execution; a parallel build may replace the
        # input path while a long-running suite is still using the staged copy.
        (self.output / "actual-rendered-tasks.yml").write_bytes(self.tasks_bytes)
        self.put(ROOT + "/tasks.yml", self.tasks_bytes.decode())
        wrapper = ("#!" + self.args.python + "\nimport json,os,sys\n"
                   "with open(" + repr(ROOT + "/calls.jsonl") + ", 'a') as f:\n"
                   " f.write(json.dumps(sys.argv[1:])+'\\n')\n"
                   "marker=" + repr(ROOT + "/fail-reload-once") + "\n"
                   "if sys.argv[-1:]==['reload'] and os.path.exists(marker):\n"
                   " os.unlink(marker)\n"
                   " sys.stderr.write('Injected one-shot reload failure\\n')\n"
                   " sys.exit(75)\n"
                   "os.execv(" + repr(self.native_postfix) + ", [" +
                   repr(self.native_postfix) + "]+sys.argv[1:])\n")
        self.put(ROOT + "/bin/postfix", wrapper, 0o755)
        play = [{"name": "Native Postfix remediation regression", "hosts": "localhost",
                 "connection": "local", "gather_facts": False,
                 "vars": {"ansible_python_interpreter": self.args.python},
                 "environment": {"PATH": ROOT + "/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                                 "ANSIBLE_NOCOLOR": "1"},
                 "tasks": [{"name": "Load actual rendered remediation",
                            "ansible.builtin.include_tasks": ROOT + "/tasks.yml"}]}]
        self.put(ROOT + "/playbook.json", json.dumps(play, indent=2))
        if self.generated_bytes:
            (self.output / "actual-generated-playbook.yml").write_bytes(self.generated_bytes)
            self.put(ROOT + "/generated.yml", self.generated_bytes.decode())

    def run(self):
        self.setup()
        selected = set() if self.args.skip_config_cases else set(self.args.case or CASES)
        for name, (content, changed) in CASES.items():
            if name not in selected:
                continue
            try:
                self.check_case(name, content, changed)
                self.results.append({"case": name, "passed": True})
                print(name + ": PASS", flush=True)
            except Exception as exc:
                self.results.append({"case": name, "passed": False, "error": str(exc)})
                print(name + ": FAIL: " + str(exc), flush=True)
        if self.args.activation:
            try:
                self.active_case()
                self.results.append({"case": "active_reload_and_smtp", "passed": True})
                print("active_reload_and_smtp: PASS", flush=True)
            except Exception as exc:
                self.results.append({"case": "active_reload_and_smtp", "passed": False, "error": str(exc)})
                print("active_reload_and_smtp: FAIL: " + str(exc), flush=True)
            finally:
                self.stop()
        if self.args.failure_cases:
            cases = [("malformed_main_read_failure", self.malformed_case),
                     ("missing_master_rollback_existing", self.missing_master_case),
                     ("missing_master_rollback_created", lambda: self.missing_master_case(True)),
                     ("injected_reload_failure_and_retry", self.reload_failure_case)]
            for name, function in cases:
                try:
                    function()
                    self.results.append({"case": name, "passed": True})
                    print(name + ": PASS", flush=True)
                except Exception as exc:
                    self.results.append({"case": name, "passed": False, "error": str(exc)})
                    print(name + ": FAIL: " + str(exc), flush=True)
        if self.args.file_preservation_cases:
            cases = [("regular_file_metadata_preserved", self.file_preservation_case),
                     ("symlink_target_and_metadata_preserved", lambda: self.file_preservation_case(True)),
                     ("symlink_validation_failure_rollback_and_retry", lambda: self.missing_master_case(symlink=True)),
                     ("dangling_symlink_target_created_and_converged", lambda: self.file_preservation_case(dangling=True)),
                     ("dangling_symlink_validation_failure_rollback_and_retry",
                      lambda: self.missing_master_case(main_missing=True, dangling=True))]
            for name, function in cases:
                try:
                    function()
                    self.results.append({"case": name, "passed": True})
                    print(name + ": PASS", flush=True)
                except Exception as exc:
                    self.results.append({"case": name, "passed": False, "error": str(exc)})
                    print(name + ": FAIL: " + str(exc), flush=True)
        # These use actual generated gates with explicitly controlled package
        # facts; the positive control prevents vacuous container-only skips.
        generated_vars = {"ansible_python_interpreter": self.args.python}
        if self.args.generated_package_fact_fixtures:
            generated_vars["ansible_facts"] = {"packages": {
                "kernel-core": [{"name": "kernel-core", "version": "fixture"}],
                "postfix": [{"name": "postfix", "version": "fixture"}],
            }}
        if self.generated_bytes:
            name = "generated_positive_control"
            try:
                self.seed(BASE + "smtpd_client_restrictions = permit\n")
                before = self.snapshot()
                require(self.run_play(check_mode=True, generated=True, extra=generated_vars) > 0,
                        "Generated positive check mode did not select remediation")
                require(self.snapshot() == before, "Generated check mode changed configuration")
                require(self.run_play(generated=True, extra=generated_vars) > 0,
                        "Generated positive control did not execute remediation")
                self.policy()
                after = self.snapshot()
                require(self.run_play(generated=True, extra=generated_vars) == 0,
                        "Generated positive repeat did not converge")
                require(self.snapshot() == after, "Generated repeat rewrote configuration")
                self.results.append({"case": name, "passed": True})
                print(name + ": PASS", flush=True)
            except Exception as exc:
                self.results.append({"case": name, "passed": False, "error": str(exc)})
                print(name + ": FAIL: " + str(exc), flush=True)
        for variable in self.args.gate_var:
            require(self.args.generated_playbook, "--gate-var requires actual --generated-playbook")
            try:
                self.seed(BASE + "smtpd_client_restrictions = permit\n")
                before = self.snapshot()
                self.run_play(generated=True, extra=dict(generated_vars, **{variable: False}))
                require(self.snapshot() == before, "Disabled generated gate changed configuration")
                self.results.append({"case": "generated_gate_off:" + variable, "passed": True})
                print("generated_gate_off:" + variable + ": PASS", flush=True)
            except Exception as exc:
                self.results.append({"case": "generated_gate_off:" + variable,
                                     "passed": False, "error": str(exc)})
                print("generated_gate_off:" + variable + ": FAIL: " + str(exc), flush=True)
        if self.args.generated_package_fact_fixtures:
            require(self.generated_bytes, "Package-fact fixtures require a generated playbook")
            for missing in ("kernel-core", "postfix"):
                name = "generated_missing_package_fact:" + missing
                try:
                    self.seed(BASE + "smtpd_client_restrictions = permit\n")
                    before = self.snapshot()
                    variables = json.loads(json.dumps(generated_vars))
                    del variables["ansible_facts"]["packages"][missing]
                    self.run_play(generated=True, extra=variables)
                    require(self.snapshot() == before, "Missing-package fact did not prevent remediation")
                    self.results.append({"case": name, "passed": True})
                    print(name + ": PASS", flush=True)
                except Exception as exc:
                    self.results.append({"case": name, "passed": False, "error": str(exc)})
                    print(name + ": FAIL: " + str(exc), flush=True)
        summary = {"harness_sha256": hashlib.sha256(self.harness_bytes).hexdigest(),
                   "tasks_sha256": hashlib.sha256(self.tasks_bytes).hexdigest(),
                   "generated_sha256": hashlib.sha256(self.generated_bytes).hexdigest() if self.generated_bytes else None,
                   "generated_package_facts_overridden": self.args.generated_package_fact_fixtures,
                   "results": self.results,
                   "limitations": ["Rendered remediation tests are not whole-role or reboot acceptance.",
                                   "Missing-package applicability needs a separately built rule and package-absent host.",
                                   "Generated gate checks run only when explicitly supplied; no synthetic gate was inserted."]}
        (self.output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
        passed = sum(item["passed"] for item in self.results)
        print("%s/%s scenarios passed" % (passed, len(self.results)))
        return 0 if passed == len(self.results) else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--container", required=True)
    parser.add_argument("--tasks", required=True, help="Unmodified SSG-rendered remediation YAML")
    parser.add_argument("--output", required=True, help="Private log directory")
    parser.add_argument("--python", default="/usr/bin/python3")
    parser.add_argument("--ansible-playbook", default="/usr/local/bin/ansible-playbook",
                        help="Installed path inside the container")
    parser.add_argument("--confirm-disposable-container", action="store_true")
    parser.add_argument("--activation", action="store_true")
    parser.add_argument("--failure-cases", action="store_true")
    parser.add_argument("--file-preservation-cases", action="store_true")
    parser.add_argument("--skip-config-cases", action="store_true")
    parser.add_argument("--case", action="append", choices=sorted(CASES))
    parser.add_argument("--generated-playbook")
    parser.add_argument("--gate-var", action="append", default=[])
    parser.add_argument("--generated-package-fact-fixtures", action="store_true",
                        help="Explicitly simulate package facts to isolate actual generated guards")
    args = parser.parse_args()
    raise SystemExit(Suite(args).run())


if __name__ == "__main__":
    main()
