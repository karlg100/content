#!/usr/bin/env python3
"""Build one rule using upstream compilation, templating, and role export APIs.

Run with ComplianceAsCode build dependencies installed. Outputs are a selected
rule fixture, not a complete STIG role or SCAP datastream.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import yaml

RULE = 'postfix_prevent_unrestricted_relay'


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--product', required=True, choices=['rhel8', 'rhel9', 'rhel10', 'ol7', 'ol8'])
    args = p.parse_args()
    root, out = args.source.resolve(), args.output.resolve()
    dest = out / args.product
    dest.mkdir(parents=True, exist_ok=True)
    config = out / 'build_config.yml'
    if not config.exists():
        config.write_text('cmake_build_type: Debug\nssg_version: [0, 1, 84]\nssg_version_str: "0.1.84"\njinja2_cache_enabled: false\nsce_enabled: "OFF"\n')
    env = dict(os.environ, PYTHONPATH=str(root))
    common = ['--build-config-yaml', str(config), '--product-yaml', str(dest / 'product.yml')]

    def run(script, argv):
        result = subprocess.run([sys.executable, str(root / 'build-scripts' / script), *map(str, argv)],
                                cwd=root, env=env, text=True, capture_output=True)
        (dest / (script + '.log')).write_text(result.stdout + result.stderr)
        result.check_returncode()

    run('compile_product.py', ['--product-yaml', root / 'products' / args.product / 'product.yml',
                              '--product-properties', root / 'product_properties',
                              '--compiled-product-yaml', dest / 'product.yml'])
    run('compile_all.py', common + ['--resolved-base', dest, '--project-root', root, '--rule-id', RULE])
    selected = dest / 'selected-rules'
    selected.mkdir(exist_ok=True)
    shutil.copy2(dest / 'rules' / (RULE + '.json'), selected)
    run('build_templated_content.py', common + [
        '--resolved-rules-dir', selected, '--templates-dir', root / 'shared/templates',
        '--checks-dir', dest / 'checks', '--platforms-dir', dest / 'platforms',
        '--cpe-items-dir', dest / 'cpe_items', '--remediations-dir', dest / 'fixes_from_templates'])
    run('collect_remediations.py', common + [
        '--resolved-rules-dir', selected, '--remediation-type', 'ansible', '--output-dir', dest / 'fixes',
        '--fixes-from-templates-dir', dest / 'fixes_from_templates', '--platforms-dir', dest / 'platforms',
        '--cpe-items-dir', dest / 'cpe_items'])
    run('build_rule_playbooks.py', ['--ssg-root', root, '--product', args.product,
        '--build-config-yaml', config, '--input-dir', dest / 'fixes/ansible',
        '--output-dir', dest / 'playbooks', '--resolved-rules-dir', selected,
        '--resolved-profiles-dir', dest / 'profiles', '--rule', RULE])

    sys.path.insert(0, str(root))
    import ssg.ansible
    snippet = (dest / 'fixes/ansible' / (RULE + '.yml')).read_text()
    processor = ssg.ansible.AnsibleSnippetsProcessor([snippet])
    processor.process_snippets()
    source_playbook = dest / (args.product + '-playbook-stig.yml')
    source_playbook.write_text(yaml.safe_dump(json.loads(json.dumps([{
        'name': 'Selected Postfix relay rule', 'hosts': 'all', 'become': True,
        'gather_facts': False, 'vars': {}, 'tasks': processor.get_ansible_tasks()}])), sort_keys=False))
    spec = importlib.util.spec_from_file_location('role_export', root / 'utils/ansible_playbook_to_role.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    converter = module.PlaybookToRoleConverter(str(source_playbook))
    gates = sorted(converter.added_variables)
    playbook = [{'name': 'Selected generated Postfix relay rule', 'hosts': 'all',
                 'become': True, 'gather_facts': False,
                 'vars': dict(converter.default_vars_data, **{gate: True for gate in gates}),
                 'tasks': converter.tasks_data}]
    (dest / 'generated-role-playbook.yml').write_text(
        yaml.safe_dump(json.loads(json.dumps(playbook)), sort_keys=False))
    (dest / 'generated-gates.json').write_text(json.dumps(gates, indent=2) + '\n')
    assert 'low_disruption' in gates and 'high_disruption' not in gates
    assert '"postfix" in ansible_facts.packages' in snippet
    print(json.dumps({'product': args.product, 'gates': gates, 'postfix_applicability': True}))


if __name__ == '__main__':
    main()
