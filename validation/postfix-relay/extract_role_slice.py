#!/usr/bin/env python3
"""Extract the tested Postfix rule directly from an actual generated role.

The role is read-only. Output is a selected-rule playbook, not the whole role.
The expected six top-level rule tasks and seven controls belong to this fix;
an incompatible role revision is rejected instead of silently testing less.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re

import yaml


RULE = "postfix_prevent_unrestricted_relay"
LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
BOOLEAN_GATE = re.compile(r"([A-Za-z_]\w*)\s*\|\s*bool")


def extract(role):
    task_bytes = (role / "tasks/main.yml").read_bytes()
    default_bytes = (role / "defaults/main.yml").read_bytes()
    tasks = yaml.load(task_bytes, Loader=LOADER)
    defaults = yaml.load(default_bytes, Loader=LOADER)
    if not isinstance(tasks, list) or not isinstance(defaults, dict):
        raise ValueError("Expected a task list and a defaults mapping")
    selected = [(index, task) for index, task in enumerate(tasks)
                if isinstance(task, dict) and RULE in task.get("tags", [])]
    if len(selected) != 6:
        raise ValueError("Expected exactly six top-level tasks tagged with the rule")
    package_tasks = [task for task in tasks[:selected[0][0]]
                     if isinstance(task, dict) and
                     ("ansible.builtin.package_facts" in task or "package_facts" in task)]
    if not package_tasks:
        raise ValueError("No preceding package-facts task found")

    gate_sets = []
    for _, task in selected:
        conditions = task.get("when", [])
        conditions = [conditions] if isinstance(conditions, str) else conditions
        names = set()
        for condition in conditions:
            match = BOOLEAN_GATE.fullmatch(condition.strip()) if isinstance(condition, str) else None
            if match and match.group(1) in defaults:
                names.add(match.group(1))
        gate_sets.append(names)
    gates = sorted(gate_sets[0])
    if len(gates) != 7 or any(names != gate_sets[0] for names in gate_sets):
        raise ValueError("Expected the same seven default-defined boolean controls on every rule task")
    if any(not isinstance(defaults[name], bool) for name in gates):
        raise ValueError("Expected boolean control values in actual role defaults")

    playbook = [{
        "name": "Selected actual generated Postfix relay tasks",
        "hosts": "all", "become": True, "gather_facts": False,
        "vars": {name: defaults[name] for name in gates},
        "tasks": [package_tasks[0]] + [task for _, task in selected],
    }]
    receipt = {
        "rule_tasks": len(selected), "package_fact_tasks": 1,
        "gate_variables": gates,
        "role_tasks_sha256": hashlib.sha256(task_bytes).hexdigest(),
        "role_defaults_sha256": hashlib.sha256(default_bytes).hexdigest(),
    }
    return playbook, receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--role", type=Path, required=True, help="Actual generated-role checkout")
    parser.add_argument("--output", type=Path, required=True, help="Selected-rule playbook path")
    args = parser.parse_args()
    playbook, receipt = extract(args.role.resolve())
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(yaml.safe_dump(playbook, sort_keys=False))
    print(json.dumps(receipt, sort_keys=True))


if __name__ == "__main__":
    main()
