import hashlib
from typing import Optional, Tuple
from .keccak import keccak256

CLONE_CREATION_PREFIX = bytes.fromhex('3d602d80600a3d3981f3')
MISTAKES = (
    ('sha3-outer', 'using SHA3-256 instead of Keccak-256 for the outer hash'),
    ('sha3-inner', 'using SHA3-256 instead of Keccak-256 for the init code hash'),
    ('hex-text-inner', "hashing the init code's hex text with 0x instead of its bytes"),
    ('hex-text-inner-no-0x', "hashing the init code's hex text without 0x instead of its bytes"),
    ('no-0xff', 'leaving the 0xff byte out of the hashed input'),
)


def sha3_256(data: bytes) -> bytes:
    return hashlib.sha3_256(data).digest()


def create2_address(deployer, salt, init_code_hash, outer=keccak256, marker=b'\xff') -> bytes:
    return outer(marker + deployer + salt + init_code_hash)[12:]


def checksum(address: bytes) -> str:
    text = address.hex()
    digest = keccak256(text.encode('ascii')).hex()
    return '0x' + ''.join(c.upper() if int(digest[i], 16) >= 8 else c for i, c in enumerate(text))


def hashcost(init_code: bytes) -> Tuple[int, int]:
    words = (len(init_code) + 31) // 32
    return words, 32000 + 6 * words


def leading_zero_bytes(address) -> int:
    return len(address) - len(address.lstrip(b'\x00'))


def clone_runtime(implementation: bytes, zeros: int = 0) -> bytes:
    return bytes.fromhex('363d3d373d3d3d363d') + bytes([0x73 - zeros]) + implementation[zeros:] + bytes.fromhex('5af43d82803e903d9160') + bytes([0x2b - zeros]) + bytes.fromhex('57fd5bf3')


def clone_creation(implementation: bytes) -> bytes:
    return CLONE_CREATION_PREFIX + clone_runtime(implementation)


def mistake_address(
    name,
    deployer,
    salt,
    code_hash,
    init_code: Optional[bytes],
    init_code_text: Optional[str] = None,
) -> Optional[bytes]:
    if name == 'sha3-outer':
        return create2_address(deployer, salt, code_hash, outer=sha3_256)
    if name == 'no-0xff':
        return create2_address(deployer, salt, code_hash, marker=b'')
    if init_code is None:
        return None
    if name == 'sha3-inner':
        inner = sha3_256(init_code)
    elif name == 'hex-text-inner':
        if init_code_text is not None:
            text = init_code_text if init_code_text.startswith('0x') else '0x' + init_code_text
        else:
            text = '0x' + init_code.hex()
        inner = keccak256(text.encode('ascii'))
    elif name == 'hex-text-inner-no-0x':
        if init_code_text is not None:
            text = init_code_text[2:] if init_code_text.startswith('0x') else init_code_text
        else:
            text = init_code.hex()
        inner = keccak256(text.encode('ascii'))
    else:
        return None
    return create2_address(deployer, salt, inner)
