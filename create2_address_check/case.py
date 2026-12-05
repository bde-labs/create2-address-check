import json
from dataclasses import dataclass
from typing import Any, Dict, Optional

MAX_BYTES = 1_000_000


class InputError(Exception):
    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


@dataclass(frozen=True)
class Case:
    deployer: str
    salt: str
    init_code: Optional[str] = None
    init_code_hash: Optional[str] = None
    stated_address: Optional[str] = None
    implementation: Optional[str] = None
    stated_runtime: Optional[str] = None


def decode(data: bytes) -> Dict[str, Any]:
    if len(data) > MAX_BYTES:
        raise InputError('larger than 1000000 bytes')
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError:
        raise InputError('not UTF-8')
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise InputError('duplicate key ' + key)
            result[key] = value
        return result
    def constant(value):
        raise ValueError(value)
    try:
        obj = json.loads(text, object_pairs_hook=pairs, parse_constant=constant)
    except (ValueError, RecursionError):
        raise InputError('not valid JSON')
    if not isinstance(obj, dict):
        raise InputError('the top level is not an object')
    return obj


def load_case(data: bytes) -> Case:
    obj = decode(data)
    allowed = {'clone', 'deployer', 'salt', 'init_code', 'init_code_hash', 'stated_address'}
    for key in sorted(obj):
        if key not in allowed:
            raise InputError('unknown key ' + key)
    for key in ('deployer', 'salt'):
        if key not in obj:
            raise InputError('missing key ' + key)
    for key in sorted(obj):
        if key != 'clone' and not isinstance(obj[key], str):
            raise InputError(key + ' is not a string')
    if 'init_code' not in obj and 'init_code_hash' not in obj:
        raise InputError('give init_code or init_code_hash')
    clone = obj.get('clone', {})
    if not isinstance(clone, dict):
        raise InputError('clone is not an object')
    for key in sorted(clone):
        if key not in ('implementation', 'stated_runtime'):
            raise InputError('unknown key clone.' + key)
    if 'clone' in obj and 'implementation' not in clone:
        raise InputError('missing key clone.implementation')
    for key in sorted(clone):
        if not isinstance(clone[key], str):
            raise InputError('clone.' + key + ' is not a string')
    return Case(obj['deployer'], obj['salt'], obj.get('init_code'), obj.get('init_code_hash'), obj.get('stated_address'), clone.get('implementation'), clone.get('stated_runtime'))
