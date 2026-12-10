"""Exercise rendered Ansible remediation against disposable configuration files."""
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from ssg.jinja import process_file

ROOT = Path(__file__).resolve().parents[3]
ANSIBLE = shutil.which("ansible-playbook")
pytestmark = pytest.mark.skipif(ANSIBLE is None, reason="ansible-playbook required")


def render(rule, tmp_path):
    context = {
        "product": "rhel8", "product_dir": str(ROOT / "products/rhel8"),
        "rule_title": "Regression", "rule_id": "regression", "pkg_system": "rpm",
        "chrony_conf_path": "/etc/chrony.conf", "chrony_d_path": "/etc/chrony.d",
        "uid_min": 1000, "nobody_uid": 65534, "dynamic_uid_min": 61184, "dynamic_uid_max": 65519,
    }
    data = process_file(str(ROOT / rule), context)
    data = data.replace("/etc/", str(tmp_path / "etc") + "/")
    data = data.replace("/var/log/", str(tmp_path / "logs") + "/")
    return [t for t in yaml.safe_load(data) if not isinstance(t, str) or not t.startswith("(xccdf-var ")]


def execute(tasks, tmp_path, variables=None, check=False):
    variables = dict(variables or {}, ansible_python_interpreter=os.path.realpath(sys.executable))
    play = [{"hosts": "localhost", "connection": "local", "gather_facts": False,
             "vars": variables, "tasks": tasks}]
    path = tmp_path / "play.yml"
    path.write_text(yaml.safe_dump(play, sort_keys=False))
    command = [ANSIBLE, "-i", "localhost,", str(path)]
    if check:
        command.append("--check")
    config = tmp_path / "ansible.cfg"
    config.write_text("[defaults]\n")
    env = dict(os.environ, ANSIBLE_CONFIG=str(config), ANSIBLE_NOCOLOR="1",
               ANSIBLE_LOCAL_TEMP=str(tmp_path / "local"), ANSIBLE_REMOTE_TEMP=str(tmp_path / "remote"))
    result = subprocess.run(command, env=env, text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, timeout=90)
    assert result.returncode == 0, result.stdout
    return int(re.findall(r"changed=(\d+)", result.stdout)[-1])


def test_reconcile_sources_across_recursive_includes(tmp_path):
    etc = tmp_path / "etc"
    confdir = etc / "chrony.d"
    sourcedir = tmp_path / "sources"
    confdir.mkdir(parents=True)
    sourcedir.mkdir()
    main = etc / "chrony.conf"
    nested = etc / "nested.conf"
    main.write_text("pool public.example iburst\nconfdir %s\nsourcedir %s\n" % (confdir, sourcedir))
    main.chmod(0o600)
    (confdir / "site.conf").write_text("server time.example.mil iburst maxpoll 10\ninclude %s\n" % nested)
    nested.write_text("server other.example iburst\n")
    (sourcedir / "dhcp.sources").write_text("server dhcp.example iburst\n")
    tasks = render("linux_os/guide/services/ntp/chronyd_specify_remote_server/ansible/shared.yml", tmp_path)
    # Daemon parsing and activation are covered separately in Linux containers.
    tasks = [t for t in tasks if t["name"] not in ["Discover chronyd configuration validation support", "Validate the updated chrony configuration",
        "Check for a running systemd manager", "Read current chrony unit state",
        "Restart chrony units that are currently active"]]
    variables = {"var_multiple_time_servers": "time.example.mil, second.example.mil"}
    assert execute(tasks, tmp_path, variables, check=True) > 0
    assert "public.example" in main.read_text()
    assert execute(tasks, tmp_path, variables) > 0
    assert "public.example" not in main.read_text()
    assert main.stat().st_mode & 0o777 == 0o600
    assert "server second.example.mil iburst" in main.read_text()
    assert "server time.example.mil" not in main.read_text()
    assert (confdir / "site.conf").read_text().startswith("server time.example.mil iburst maxpoll 10\n")
    assert nested.read_text() == ""
    assert (sourcedir / "dhcp.sources").read_text() == ""
    assert execute(tasks, tmp_path, variables) == 0


def test_recursive_include_cycle_fails_before_editing(tmp_path):
    main = tmp_path / "etc/chrony.conf"
    main.parent.mkdir()
    original = "pool public.example iburst\ninclude %s\n" % main
    main.write_text(original)
    tasks = render("linux_os/guide/services/ntp/chronyd_specify_remote_server/ansible/shared.yml", tmp_path)
    command = next(t["ansible.builtin.command"]["argv"] for t in tasks
        if t["name"] == "Discover chrony configuration files and effective source declarations")
    result = subprocess.run([sys.executable, "-c", command[2], str(main)], text=True,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=20)
    assert result.returncode != 0 and "Recursive chrony include" in result.stdout
    assert main.read_text() == original


def test_missing_main_configuration_is_created(tmp_path):
    main = tmp_path / "etc/chrony.conf"
    main.parent.mkdir()
    tasks = render("linux_os/guide/services/ntp/chronyd_specify_remote_server/ansible/shared.yml", tmp_path)
    tasks = [t for t in tasks if t["name"] not in ["Discover chronyd configuration validation support", "Validate the updated chrony configuration",
        "Check for a running systemd manager", "Read current chrony unit state",
        "Restart chrony units that are currently active"]]
    variables = {"var_multiple_time_servers": "time.example.mil"}
    assert execute(tasks, tmp_path, variables, check=True) > 0
    assert not main.exists()
    assert execute(tasks, tmp_path, variables) > 0
    assert main.read_text() == "server time.example.mil iburst\n"
    assert execute(tasks, tmp_path, variables) == 0


def test_symlinked_configuration_preserves_links(tmp_path):
    etc = tmp_path / "etc"
    etc.mkdir()
    target = etc / "managed-chrony.conf"
    main = etc / "chrony.conf"
    include_target = etc / "managed-sources.conf"
    include_link = etc / "sources.conf"
    target.write_text("pool public.example iburst\ninclude %s\n" % include_link)
    include_target.write_text("server time.example.mil iburst maxpoll 10\n")
    main.symlink_to(target)
    include_link.symlink_to(include_target)
    tasks = render("linux_os/guide/services/ntp/chronyd_specify_remote_server/ansible/shared.yml", tmp_path)
    tasks = [t for t in tasks if t["name"] not in ["Discover chronyd configuration validation support", "Validate the updated chrony configuration",
        "Check for a running systemd manager", "Read current chrony unit state",
        "Restart chrony units that are currently active"]]
    variables = {"var_multiple_time_servers": "time.example.mil, second.example.mil"}
    assert execute(tasks, tmp_path, variables) > 0
    assert main.is_symlink() and include_link.is_symlink()
    assert "public.example" not in target.read_text()
    assert "second.example.mil" in target.read_text()
    assert include_target.read_text() == "server time.example.mil iburst maxpoll 10\n"
    assert execute(tasks, tmp_path, variables) == 0


def test_confdir_uses_first_matching_basename(tmp_path):
    etc = tmp_path / "etc"
    first, second = etc / "first", etc / "second"
    first.mkdir(parents=True)
    second.mkdir()
    main = etc / "chrony.conf"
    main.write_text("confdir %s %s\n" % (first, second))
    (first / "same.conf").write_text("server public.example iburst\n")
    (second / "same.conf").write_text("server time.example.mil iburst\n")
    tasks = render("linux_os/guide/services/ntp/chronyd_specify_remote_server/ansible/shared.yml", tmp_path)
    tasks = [t for t in tasks if t["name"] not in ["Discover chronyd configuration validation support",
        "Validate the updated chrony configuration", "Check for a running systemd manager", "Read current chrony unit state",
        "Restart chrony units that are currently active"]]
    assert execute(tasks, tmp_path, {"var_multiple_time_servers": "time.example.mil"}) > 0
    assert "server time.example.mil iburst" in main.read_text()
    assert (first / "same.conf").read_text() == ""
    assert (second / "same.conf").read_text() == "server time.example.mil iburst\n"
    assert execute(tasks, tmp_path, {"var_multiple_time_servers": "time.example.mil"}) == 0


def test_fresh_unit_probe_survives_profile_assembly(tmp_path):
    from ssg.ansible import AnsibleSnippetsProcessor

    tasks = render("linux_os/guide/services/ntp/chronyd_specify_remote_server/ansible/shared.yml", tmp_path)
    processor = AnsibleSnippetsProcessor([yaml.safe_dump(tasks)])
    processor.process_snippets()
    assembled = processor.get_ansible_tasks()
    names = [t["name"] for t in assembled]
    probe = next(t for t in assembled if t["name"] == "Read current chrony unit state")
    restart = next(t for t in assembled if t["name"] == "Restart chrony units that are currently active")
    assert names.index("Add missing approved chrony time sources") < names.index(probe["name"])
    assert names.index(probe["name"]) < names.index(restart["name"])
    assert probe["ansible.builtin.command"]["argv"][:2] == ["systemctl", "is-active"]
    assert "services" not in str(probe.get("when", []))
    assert restart["ansible.builtin.systemd"]["state"] == "restarted"
