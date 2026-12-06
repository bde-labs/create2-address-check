import json
import sys
from .case import InputError, MAX_BYTES, load_case
from .checks import check_case

USAGE = 'usage: python3 -B -m create2_address_check [--json] FILE.json...'
FOOTER = 'not checked: whether code exists at the address, EIP-684 collisions, CREATE (nonce-based) addresses, CREATE3, ERC-1167 clones with immutable arguments, EIP-1967 proxies, memory expansion gas'


def read_file(path) -> bytes:
    with open(path, 'rb') as stream:
        return stream.read(MAX_BYTES + 1)


def render(name, report) -> str:
    return ''.join('%s %s %s: %s (%s)\n' % (name, f.check_id, f.severity, f.message, f.source) for f in report.findings)


def to_json(name, report) -> dict:
    return {'file': name, 'findings': [{'check': f.check_id, 'severity': f.severity, 'message': f.message, 'source': f.source} for f in report.findings]}


def main(argv, stdout, stderr, reader=read_file) -> int:
    json_mode = False
    files = []
    for arg in argv:
        if arg == '--json' and not json_mode:
            json_mode = True
        elif arg.startswith('-'):
            stderr.write(USAGE + '\n')
            return 2
        else:
            files.append(arg)
    if not files:
        stderr.write(USAGE + '\n')
        return 2
    results = []
    status = 0
    for name in files:
        try:
            report = check_case(load_case(reader(name)))
        except OSError:
            stderr.write(name + ': input error: cannot read file\n')
            status = 2
            continue
        except InputError as exc:
            stderr.write(name + ': input error: ' + exc.message + '\n')
            status = 2
            continue
        if report.has_error and status == 0:
            status = 1
        if json_mode:
            results.append(to_json(name, report))
        else:
            stdout.write(render(name, report))
    if json_mode:
        stdout.write(json.dumps({'files': results, 'not_checked': FOOTER}, indent=2, sort_keys=True) + '\n')
    else:
        stdout.write(FOOTER + '\n')
    return status


def main_cli() -> int:
    return main(sys.argv[1:], sys.stdout, sys.stderr)
