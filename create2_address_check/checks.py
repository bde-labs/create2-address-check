import re
from dataclasses import dataclass, field
from typing import List, Optional
from .case import Case
from .keccak import keccak256
from . import rules

EIP1014 = 'EIP-1014'
EIP55 = 'EIP-55'
ERC1167 = 'ERC-1167'


@dataclass(frozen=True)
class Finding:
    check_id: str
    severity: str
    message: str
    source: str


@dataclass
class Report:
    findings: List[Finding] = field(default_factory=list)

    @property
    def has_error(self) -> bool:
        return any(f.severity == 'error' for f in self.findings)

    def add(self, check_id, severity, message, source):
        self.findings.append(Finding(check_id, severity, message, source))


def parse_hex(text) -> Optional[bytes]:
    if re.fullmatch(r'0x(?:[0-9a-fA-F]{2})*', text):
        return bytes.fromhex(text[2:])
    return None


def check_case(case: Case) -> Report:
    report = Report()
    fields = [('deployer', case.deployer), ('salt', case.salt), ('init_code', case.init_code), ('init_code_hash', case.init_code_hash), ('stated_address', case.stated_address), ('clone.implementation', case.implementation), ('clone.stated_runtime', case.stated_runtime)]
    parsed = {}
    for name, text in fields:
        if text is None:
            continue
        value = parse_hex(text)
        parsed[name] = value
        if value is None:
            report.add('hex', 'error', name + ' is not 0x followed by an even number of hex digits', ERC1167 if name.startswith('clone.') else EIP1014)
    for name, size, check_id in [('deployer', 20, 'deployer-length'), ('salt', 32, 'salt-length'), ('init_code_hash', 32, 'hash-length'), ('stated_address', 20, 'address-length'), ('clone.implementation', 20, 'address-length')]:
        value = parsed.get(name)
        if value is not None and len(value) != size:
            message = '%s must be %d bytes, found %d' % (name, size, len(value))
            if name == 'salt':
                message += '; the tool never pads, and left and right padding of a short value give different addresses'
            report.add(check_id, 'error', message, ERC1167 if name.startswith('clone.') else EIP1014)
    code = parsed.get('init_code')
    supplied_hash = parsed.get('init_code_hash')
    code_hash = keccak256(code) if code is not None else supplied_hash
    if code is not None and supplied_hash is not None and len(supplied_hash) == 32 and code_hash != supplied_hash:
        report.add('both-init', 'error', 'init_code_hash is not the Keccak-256 of init_code (0x%s)' % code_hash.hex(), EIP1014)
    if report.has_error:
        return report
    deployer, salt = parsed['deployer'], parsed['salt']
    address = rules.create2_address(deployer, salt, code_hash)
    spelling = rules.checksum(address)
    report.add('address', 'info', 'CREATE2 address %s (init code hash 0x%s)' % (spelling, code_hash.hex()), EIP1014)
    if code is not None:
        words, gas = rules.hashcost(code)
        report.add('hashcost', 'info', 'gas %d = 32000 + 6 x %d (32-byte words of init code, rounded up)' % (gas, words), EIP1014)
    stated = parsed.get('stated_address')
    if stated is not None:
        if stated == address:
            report.add('address-match', 'info', 'stated_address is the CREATE2 address', EIP1014)
        else:
            report.add('address-mismatch', 'error', 'stated_address %s is not the CREATE2 address %s' % (case.stated_address, spelling), EIP1014)
            for name, description in rules.MISTAKES:
                candidates = [rules.mistake_address(name, deployer, salt, code_hash, code, case.init_code)]
                if code is not None and case.init_code is not None and name in ('hex-text-inner', 'hex-text-inner-no-0x'):
                    lower_text = '0x' + code.hex()
                    if case.init_code != lower_text:
                        candidates.append(rules.mistake_address(name, deployer, salt, code_hash, code, lower_text))
                if stated in candidates:
                    report.add('likely-mistake', 'info', '%s: the stated address comes from %s' % (name, description), EIP1014)
                    break
            else:
                report.add('no-known-mistake', 'info', 'no known mistake gives the stated address', EIP1014)
        correct = rules.checksum(stated)
        digits = case.stated_address[2:]
        if case.stated_address != correct:
            if digits == digits.lower() or digits == digits.upper():
                report.add('no-checksum', 'info', 'stated_address uses one letter case, so it carries no EIP-55 checksum', EIP55)
            else:
                report.add('checksum', 'error', 'stated_address %s fails the EIP-55 checksum; the checksummed spelling is %s' % (case.stated_address, correct), EIP55)
    impl = parsed.get('clone.implementation')
    if impl is not None:
        runtime = rules.clone_runtime(impl)
        creation_hash = keccak256(rules.clone_creation(impl))
        clone_address = rules.checksum(rules.create2_address(deployer, salt, creation_hash))
        report.add('clone-runtime', 'info', 'runtime 0x%s (45 bytes)' % runtime.hex(), ERC1167)
        report.add('clone-address', 'info', 'creation code 55 bytes, hash 0x%s, CREATE2 address %s' % (creation_hash.hex(), clone_address), ERC1167)
        s = parsed.get('clone.stated_runtime')
        if s is not None:
            z = rules.leading_zero_bytes(impl)
            short_ok = 1 <= z <= 19
            short = rules.clone_runtime(impl, z) if short_ok else None
            if s == runtime:
                report.add('clone-form', 'info', 'stated_runtime is the canonical 45-byte form', ERC1167)
            elif short_ok and s == short:
                report.add('clone-form', 'info', 'stated_runtime is the shortened %d-byte form for %d leading zero bytes (PUSH%d, jump target 0x%02x)' % (45-z, z, 20-z, 0x2b-z), ERC1167)
            else:
                use_short = short_ok and len(s) == 45-z
                expected = short if use_short else runtime
                zeros = z if use_short else 0
                form = 'shortened' if use_short else 'canonical'
                if len(s) != len(expected):
                    allowed = '45 or %d' % (45-z) if short_ok else '45'
                    message = 'stated_runtime is %d bytes, not %s' % (len(s), allowed)
                else:
                    i = next(i for i in range(len(s)) if s[i] != expected[i])
                    region = 'fixed code' if i < 9 else 'PUSH opcode' if i == 9 else 'implementation address' if i < 30-zeros else 'jump target' if i == len(expected)-5 else 'fixed code'
                    message = 'stated_runtime differs from the %s form at byte %d (%s): expected 0x%02x, found 0x%02x' % (form, i, region, expected[i], s[i])
                report.add('clone-layout', 'error', message, ERC1167)
    return report
