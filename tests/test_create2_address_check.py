import hashlib
import io
import json
import unittest
from typing import Any, Dict, List, Tuple

from create2_address_check import rules
from create2_address_check.case import MAX_BYTES, InputError, load_case
from create2_address_check.checks import Report, check_case
from create2_address_check.cli import FOOTER, USAGE, main
from create2_address_check.keccak import keccak256

ZERO20 = "0x" + "00" * 20
ZERO32 = "0x" + "00" * 32
ONE32 = "0x" + "00" * 31 + "01"
DEAD = "0xdeadbeef00000000000000000000000000000000"
DEAD_LOW = "0x00000000000000000000000000000000deadbeef"
CAFE = "0x" + "00" * 28 + "cafebabe"
ONES = "0x" + "11" * 20
IMPL = "0x" + "be" * 20
IMPL_Z4 = "0x" + "00" * 4 + "be" * 16
RUNTIME = "0x363d3d373d3d3d363d73" + "be" * 20 + "5af43d82803e903d91602b57fd5bf3"
SHORT = "0x363d3d373d3d3d363d6f" + "be" * 16 + "5af43d82803e903d91602757fd5bf3"
EXAMPLE3 = "0x70f2b2914A2a4b783FaEFb75f459A580616Fcb5e"


def data(case: Dict[str, Any]) -> bytes:
    return json.dumps(case).encode("utf-8")


def run(case: Dict[str, Any]) -> Report:
    return check_case(load_case(data(case)))


def ids(report: Report) -> List[str]:
    return [f.check_id for f in report.findings]


def find(report: Report, check_id: str) -> Tuple[str, str, str]:
    for f in report.findings:
        if f.check_id == check_id:
            return (f.severity, f.message, f.source)
    raise AssertionError("no finding " + check_id)


def example3(**extra: Any) -> Dict[str, Any]:
    case: Dict[str, Any] = {"deployer": ZERO20, "salt": ZERO32, "init_code": "0xdeadbeef"}
    case.update(extra)
    return case


def address_of(report: Report) -> str:
    message = find(report, "address")[1]
    return message.split(" ")[2]


def call(argv: List[str], files: Dict[str, bytes]) -> Tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()

    def reader(name: str) -> bytes:
        if name not in files:
            raise OSError(name)
        return files[name]

    code = main(argv, out, err, reader=reader)
    return code, out.getvalue(), err.getvalue()


class KeccakTest(unittest.TestCase):
    def test_keccak_known_values(self) -> None:
        self.assertEqual(keccak256(b"transfer(address,uint256)").hex()[:8], "a9059cbb")
        self.assertEqual(keccak256(b"Transfer(address,address,uint256)").hex()[:8], "ddf252ad")
        self.assertEqual(keccak256(b"").hex(), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")

    def test_keccak_is_not_sha3(self) -> None:
        self.assertNotEqual(keccak256(b""), hashlib.sha3_256(b"").digest())
        self.assertEqual(rules.sha3_256(b""), hashlib.sha3_256(b"").digest())

    def test_keccak_block_edges(self) -> None:
        self.assertEqual(keccak256(b"a" * 135).hex()[:8], "34367dc2")
        self.assertEqual(keccak256(b"a" * 136).hex()[:8], "a6c4d403")
        self.assertEqual(keccak256(b"a" * 137).hex()[:8], "d869f639")


class Eip1014Test(unittest.TestCase):
    def check_example(self, deployer: str, salt: str, code: str, expected: str, gas: int) -> None:
        report = run({"deployer": deployer, "salt": salt, "init_code": code, "stated_address": expected})
        self.assertEqual(address_of(report), expected)
        self.assertIn("gas %d = " % gas, find(report, "hashcost")[1])
        self.assertEqual(ids(report), ["address", "hashcost", "address-match"])
        self.assertFalse(report.has_error)

    def test_eip1014_example_0(self) -> None:
        self.check_example(ZERO20, ZERO32, "0x00", "0x4D1A2e2bB4F88F0250f26Ffff098B0b30B26BF38", 32006)

    def test_eip1014_example_1(self) -> None:
        self.check_example(DEAD, ZERO32, "0x00", "0xB928f69Bb1D91Cd65274e3c79d8986362984fDA3", 32006)

    def test_eip1014_example_2(self) -> None:
        salt = "0x000000000000000000000000feed000000000000000000000000000000000000"
        self.check_example(DEAD, salt, "0x00", "0xD04116cDd17beBE565EB2422F2497E06cC1C9833", 32006)

    def test_eip1014_example_3(self) -> None:
        self.check_example(ZERO20, ZERO32, "0xdeadbeef", EXAMPLE3, 32006)

    def test_eip1014_example_4(self) -> None:
        self.check_example(DEAD_LOW, CAFE, "0xdeadbeef", "0x60f3f640a8508fC6a86d45DF051962668E1e8AC7", 32006)

    def test_eip1014_example_5(self) -> None:
        self.check_example(DEAD_LOW, CAFE, "0x" + "deadbeef" * 11, "0x1d8bfDC5D46DC4f61D6b6115972536eBE6A8854C", 32012)

    def test_eip1014_example_6(self) -> None:
        self.check_example(ZERO20, ZERO32, "0x", "0xE33C0C7F7df4809055C3ebA6c09CFe4BaF1BD9e0", 32000)

    def test_address_message(self) -> None:
        report = run(example3())
        self.assertEqual(
            find(report, "address"),
            ("info", "CREATE2 address " + EXAMPLE3 + " (init code hash 0xd4fd4e189132273036449fc9e11198c739161b4c0116a9a2dccdfa1c492006f1)", "EIP-1014"),
        )
        self.assertEqual(find(report, "hashcost"), ("info", "gas 32006 = 32000 + 6 x 1 (32-byte words of init code, rounded up)", "EIP-1014"))
        self.assertEqual(ids(report), ["address", "hashcost"])

    def test_hash_only_has_no_hashcost(self) -> None:
        code_hash = "0xd4fd4e189132273036449fc9e11198c739161b4c0116a9a2dccdfa1c492006f1"
        report = run({"deployer": ZERO20, "salt": ZERO32, "init_code_hash": code_hash})
        self.assertEqual(ids(report), ["address"])
        self.assertEqual(address_of(report), EXAMPLE3)

    def test_both_init_agree(self) -> None:
        code_hash = "0xd4fd4e189132273036449fc9e11198c739161b4c0116a9a2dccdfa1c492006f1"
        report = run(example3(init_code_hash=code_hash))
        self.assertEqual(ids(report), ["address", "hashcost"])

    def test_both_init_disagree(self) -> None:
        report = run(example3(init_code_hash=ZERO32))
        self.assertEqual(ids(report), ["both-init"])
        self.assertEqual(
            find(report, "both-init"),
            ("error", "init_code_hash is not the Keccak-256 of init_code (0xd4fd4e189132273036449fc9e11198c739161b4c0116a9a2dccdfa1c492006f1)", "EIP-1014"),
        )


class SpellingTest(unittest.TestCase):
    def test_checksum_function(self) -> None:
        self.assertEqual(rules.checksum(bytes.fromhex(EXAMPLE3[2:].lower())), EXAMPLE3)
        self.assertEqual(rules.checksum(bytes(20)), ZERO20)

    def test_lower_case_no_checksum(self) -> None:
        report = run(example3(stated_address=EXAMPLE3.lower()))
        self.assertEqual(ids(report), ["address", "hashcost", "address-match", "no-checksum"])
        self.assertEqual(find(report, "no-checksum"), ("info", "stated_address uses one letter case, so it carries no EIP-55 checksum", "EIP-55"))
        self.assertFalse(report.has_error)

    def test_upper_case_no_checksum(self) -> None:
        report = run(example3(stated_address="0x" + EXAMPLE3[2:].upper()))
        self.assertEqual(ids(report)[-1], "no-checksum")
        self.assertFalse(report.has_error)

    def test_bad_checksum(self) -> None:
        stated = "0x70F2b2914A2a4b783FaEFb75f459A580616Fcb5e"
        report = run(example3(stated_address=stated))
        self.assertEqual(ids(report), ["address", "hashcost", "address-match", "checksum"])
        self.assertEqual(
            find(report, "checksum"),
            ("error", "stated_address " + stated + " fails the EIP-55 checksum; the checksummed spelling is " + EXAMPLE3, "EIP-55"),
        )

    def test_digits_only_address(self) -> None:
        report = run({"deployer": ZERO20, "salt": ZERO32, "init_code": "0x", "stated_address": "0x" + "12" * 20})
        self.assertEqual(ids(report), ["address", "hashcost", "address-mismatch", "no-known-mistake"])


class MistakeTest(unittest.TestCase):
    def mistake(self, stated: str) -> str:
        report = run(example3(stated_address=stated))
        self.assertTrue(report.has_error)
        self.assertEqual(find(report, "address-mismatch")[0], "error")
        return find(report, "likely-mistake")[1]

    def test_mistake_sha3_outer(self) -> None:
        self.assertEqual(
            self.mistake("0xcc9ddb43ea188708141e9aa085cc37a314149ac3"),
            "sha3-outer: the stated address comes from using SHA3-256 instead of Keccak-256 for the outer hash",
        )

    def test_mistake_sha3_inner(self) -> None:
        self.assertEqual(
            self.mistake("0x53035bc5eb9be156facb1053752e0d186222dac1"),
            "sha3-inner: the stated address comes from using SHA3-256 instead of Keccak-256 for the init code hash",
        )

    def test_mistake_hex_text_inner(self) -> None:
        self.assertEqual(
            self.mistake("0x06f659e8ed6b2bfab4c26dcc34bb42210e356de0"),
            "hex-text-inner: the stated address comes from hashing the init code's hex text with 0x instead of its bytes",
        )

    def test_mistake_hex_text_inner_no_0x(self) -> None:
        self.assertEqual(
            self.mistake("0x959e58b699abba35d20c7b92c20199f036d365c8"),
            "hex-text-inner-no-0x: the stated address comes from hashing the init code's hex text without 0x instead of its bytes",
        )

    def test_mistake_hex_text_inner_preserves_casing(self) -> None:
        deployer = bytes(20)
        salt = bytes(32)
        for text in ("0xDEADBEEF", "0xDeAdBeEf"):
            with_0x = "0x" + rules.create2_address(deployer, salt, keccak256(text.encode("ascii"))).hex()
            report = run(example3(init_code=text, stated_address=with_0x))
            self.assertEqual(
                find(report, "likely-mistake")[1],
                "hex-text-inner: the stated address comes from hashing the init code's hex text with 0x instead of its bytes",
            )
            no_0x = "0x" + rules.create2_address(deployer, salt, keccak256(text[2:].encode("ascii"))).hex()
            report = run(example3(init_code=text, stated_address=no_0x))
            self.assertEqual(
                find(report, "likely-mistake")[1],
                "hex-text-inner-no-0x: the stated address comes from hashing the init code's hex text without 0x instead of its bytes",
            )
        report = run(example3(init_code="0xDEADBEEF", stated_address="0x2573f9f3767dee11c9fb6cef0d5293bc9d5af393"))
        self.assertTrue(find(report, "likely-mistake")[1].startswith("hex-text-inner: "))
        report = run(example3(init_code="0xDEADBEEF", stated_address="0x06f659e8ed6b2bfab4c26dcc34bb42210e356de0"))
        self.assertTrue(find(report, "likely-mistake")[1].startswith("hex-text-inner: "))

    def test_mistake_no_0xff(self) -> None:
        self.assertEqual(
            self.mistake("0xec42d0662005dccd83a44b98428257d83936b160"),
            "no-0xff: the stated address comes from leaving the 0xff byte out of the hashed input",
        )

    def test_mismatch_message(self) -> None:
        stated = "0xec42d0662005dccd83a44b98428257d83936b160"
        report = run(example3(stated_address=stated))
        self.assertEqual(ids(report), ["address", "hashcost", "address-mismatch", "likely-mistake", "no-checksum"])
        self.assertEqual(
            find(report, "address-mismatch"),
            ("error", "stated_address " + stated + " is not the CREATE2 address " + EXAMPLE3, "EIP-1014"),
        )

    def test_no_known_mistake(self) -> None:
        report = run(example3(stated_address="0x" + "ab" * 20))
        self.assertEqual(find(report, "no-known-mistake"), ("info", "no known mistake gives the stated address", "EIP-1014"))

    def test_hash_only_skips_code_mistakes(self) -> None:
        code_hash = "0xd4fd4e189132273036449fc9e11198c739161b4c0116a9a2dccdfa1c492006f1"
        sha3_inner = "0x53035bc5eb9be156facb1053752e0d186222dac1"
        report = run({"deployer": ZERO20, "salt": ZERO32, "init_code_hash": code_hash, "stated_address": sha3_inner})
        self.assertEqual(ids(report), ["address", "address-mismatch", "no-known-mistake", "no-checksum"])
        no_ff = "0xec42d0662005dccd83a44b98428257d83936b160"
        report = run({"deployer": ZERO20, "salt": ZERO32, "init_code_hash": code_hash, "stated_address": no_ff})
        self.assertTrue(find(report, "likely-mistake")[1].startswith("no-0xff: "))
        sha3_outer = "0xcc9ddb43ea188708141e9aa085cc37a314149ac3"
        report = run({"deployer": ZERO20, "salt": ZERO32, "init_code_hash": code_hash, "stated_address": sha3_outer})
        self.assertTrue(find(report, "likely-mistake")[1].startswith("sha3-outer: "))


class SaltTest(unittest.TestCase):
    def test_salt_left_and_right_padding(self) -> None:
        left = run({"deployer": DEAD, "salt": ONE32, "init_code": "0x00"})
        right = run({"deployer": DEAD, "salt": "0x01" + "00" * 31, "init_code": "0x00"})
        self.assertEqual(address_of(left).lower(), "0xeffe671e6241d3d9d100f1d519b44a70d9860b56")
        self.assertEqual(address_of(right).lower(), "0xca99021a0d2cce5a8d07d937e821339f6253cc30")

    def test_salt_length(self) -> None:
        report = run({"deployer": DEAD, "salt": "0x01", "init_code": "0x00"})
        self.assertEqual(ids(report), ["salt-length"])
        self.assertEqual(
            find(report, "salt-length"),
            ("error", "salt must be 32 bytes, found 1; the tool never pads, and left and right padding of a short value give different addresses", "EIP-1014"),
        )


class InputFindingTest(unittest.TestCase):
    def test_deployer_length(self) -> None:
        report = run(example3(deployer="0x" + "00" * 19))
        self.assertEqual(find(report, "deployer-length"), ("error", "deployer must be 20 bytes, found 19", "EIP-1014"))
        self.assertEqual(ids(report), ["deployer-length"])

    def test_hex_rules(self) -> None:
        for bad in ["0x0", "deadbeef", "0Xdeadbeef", "0xdeadbeeg", "0x dead", "", "0x١٢"]:
            report = run(example3(init_code=bad))
            self.assertEqual(ids(report), ["hex"], bad)
        self.assertEqual(
            find(run(example3(init_code="0x0")), "hex"),
            ("error", "init_code is not 0x followed by an even number of hex digits", "EIP-1014"),
        )
        self.assertEqual(ids(run(example3(init_code="0xDEADBEEF"))), ["address", "hashcost"])

    def test_hash_and_address_lengths(self) -> None:
        report = run({"deployer": ZERO20, "salt": ZERO32, "init_code_hash": "0x00", "stated_address": "0x00"})
        self.assertEqual(ids(report), ["hash-length", "address-length"])
        self.assertEqual(find(report, "hash-length")[1], "init_code_hash must be 32 bytes, found 1")
        report = run(example3(clone={"implementation": "0xbe"}))
        self.assertEqual(find(report, "address-length"), ("error", "clone.implementation must be 20 bytes, found 1", "ERC-1167"))

    def test_all_input_errors_reported(self) -> None:
        report = run({"deployer": "0x1", "salt": "0x01", "init_code": "x", "clone": {"implementation": "0x", "stated_runtime": "0xz"}})
        self.assertEqual(ids(report), ["hex", "hex", "hex", "salt-length", "address-length"])
        self.assertEqual([f.source for f in report.findings], ["EIP-1014", "EIP-1014", "ERC-1167", "EIP-1014", "ERC-1167"])
        self.assertEqual(report.findings[2].message, "clone.stated_runtime is not 0x followed by an even number of hex digits")


class CloneTest(unittest.TestCase):
    def clone(self, implementation: str, stated: Any = None) -> Report:
        clone: Dict[str, Any] = {"implementation": implementation}
        if stated is not None:
            clone["stated_runtime"] = stated
        return run({"deployer": ONES, "salt": ONE32, "init_code": "0x", "clone": clone})

    def test_clone_bytes(self) -> None:
        implementation = bytes.fromhex(IMPL[2:])
        self.assertEqual("0x" + rules.clone_runtime(implementation).hex(), RUNTIME)
        creation = rules.clone_creation(implementation)
        self.assertEqual(len(creation), 55)
        self.assertEqual(creation.hex()[:24], "3d602d80600a3d3981f3363d")
        self.assertEqual(keccak256(creation).hex(), "60a146579875aca032c9566ded6fc12bea362d66b7f2aa0f440db7bd8a90a4fe")
        self.assertEqual("0x" + rules.clone_runtime(bytes.fromhex(IMPL_Z4[2:]), 4).hex(), SHORT)

    def test_clone_address(self) -> None:
        report = self.clone(IMPL)
        self.assertEqual(ids(report), ["address", "hashcost", "clone-runtime", "clone-address"])
        self.assertEqual(find(report, "clone-runtime"), ("info", "runtime " + RUNTIME + " (45 bytes)", "ERC-1167"))
        self.assertEqual(
            find(report, "clone-address"),
            ("info", "creation code 55 bytes, hash 0x60a146579875aca032c9566ded6fc12bea362d66b7f2aa0f440db7bd8a90a4fe, CREATE2 address 0x0454F09ce65D6DaF03231A8FFb12B40F03fA95d2", "ERC-1167"),
        )

    def test_clone_canonical_form(self) -> None:
        report = self.clone(IMPL, RUNTIME.upper().replace("0X", "0x"))
        self.assertEqual(find(report, "clone-form"), ("info", "stated_runtime is the canonical 45-byte form", "ERC-1167"))
        self.assertFalse(report.has_error)

    def test_clone_short_form(self) -> None:
        report = self.clone(IMPL_Z4, SHORT)
        self.assertEqual(
            find(report, "clone-form"),
            ("info", "stated_runtime is the shortened 41-byte form for 4 leading zero bytes (PUSH16, jump target 0x27)", "ERC-1167"),
        )
        canonical = "0x363d3d373d3d3d363d73" + IMPL_Z4[2:] + "5af43d82803e903d91602b57fd5bf3"
        self.assertEqual(find(self.clone(IMPL_Z4, canonical), "clone-form")[1], "stated_runtime is the canonical 45-byte form")

    def test_clone_short_form_needs_zeros(self) -> None:
        stated = "0x363d3d373d3d3d363d6f" + "be" * 16 + "5af43d82803e903d91602757fd5bf3"
        report = self.clone(IMPL, stated)
        self.assertEqual(find(report, "clone-layout"), ("error", "stated_runtime is 41 bytes, not 45", "ERC-1167"))

    def test_clone_missing_gas_byte(self) -> None:
        report = self.clone(IMPL, RUNTIME.replace("5af4", "f4"))
        self.assertEqual(find(report, "clone-layout")[1], "stated_runtime is 44 bytes, not 45")
        report = self.clone(IMPL_Z4, SHORT[:-2])
        self.assertEqual(find(report, "clone-layout")[1], "stated_runtime is 40 bytes, not 45 or 41")

    def test_clone_jump_target(self) -> None:
        report = self.clone(IMPL, RUNTIME.replace("602b57", "602c57"))
        self.assertEqual(
            find(report, "clone-layout"),
            ("error", "stated_runtime differs from the canonical form at byte 40 (jump target): expected 0x2b, found 0x2c", "ERC-1167"),
        )
        report = self.clone(IMPL_Z4, SHORT.replace("602757", "602b57"))
        self.assertEqual(find(report, "clone-layout")[1], "stated_runtime differs from the shortened form at byte 36 (jump target): expected 0x27, found 0x2b")

    def test_clone_wrong_address_and_opcode(self) -> None:
        report = self.clone(IMPL, RUNTIME.replace("be" * 20, "be" * 19 + "bf"))
        self.assertEqual(find(report, "clone-layout")[1], "stated_runtime differs from the canonical form at byte 29 (implementation address): expected 0xbe, found 0xbf")
        report = self.clone(IMPL, RUNTIME.replace("363d73", "363d74"))
        self.assertEqual(find(report, "clone-layout")[1], "stated_runtime differs from the canonical form at byte 9 (PUSH opcode): expected 0x73, found 0x74")
        report = self.clone(IMPL, "0x00" + RUNTIME[4:])
        self.assertEqual(find(report, "clone-layout")[1], "stated_runtime differs from the canonical form at byte 0 (fixed code): expected 0x36, found 0x00")

    def test_clone_zero_implementation(self) -> None:
        zero = "0x363d3d373d3d3d363d73" + "00" * 20 + "5af43d82803e903d91602b57fd5bf3"
        self.assertFalse(self.clone(ZERO20, zero).has_error)
        self.assertEqual(find(self.clone(ZERO20, "0x363d3d373d3d3d363d5f5af43d82803e903d91601757fd5bf3"), "clone-layout")[1], "stated_runtime is 25 bytes, not 45")


class LoadTest(unittest.TestCase):
    def error(self, raw: bytes) -> str:
        with self.assertRaises(InputError) as ctx:
            load_case(raw)
        return ctx.exception.message

    def test_structure_errors(self) -> None:
        self.assertEqual(self.error(b"{"), "not valid JSON")
        self.assertEqual(self.error(b"[]"), "the top level is not an object")
        self.assertEqual(self.error(b"\xff"), "not UTF-8")
        self.assertEqual(self.error(b'{"salt": NaN}'), "not valid JSON")
        self.assertEqual(self.error(b'{"salt": "0x", "salt": "0x"}'), "duplicate key salt")
        self.assertEqual(self.error(b" " * (MAX_BYTES + 1)), "larger than 1000000 bytes")
        self.assertEqual(self.error(b"[" * 100000), "not valid JSON")

    def test_key_rules(self) -> None:
        self.assertEqual(self.error(data(example3(Salt="0x"))), "unknown key Salt")
        self.assertEqual(self.error(data({"salt": ZERO32, "init_code": "0x"})), "missing key deployer")
        self.assertEqual(self.error(data({"deployer": ZERO20, "salt": ZERO32})), "give init_code or init_code_hash")
        self.assertEqual(self.error(data(example3(salt=0))), "salt is not a string")
        self.assertEqual(self.error(data(example3(stated_address=None))), "stated_address is not a string")
        self.assertEqual(self.error(data(example3(clone="0x"))), "clone is not an object")
        self.assertEqual(self.error(data(example3(clone={}))), "missing key clone.implementation")
        self.assertEqual(self.error(data(example3(clone={"implementation": IMPL, "runtime": "0x"}))), "unknown key clone.runtime")
        self.assertEqual(self.error(data(example3(clone={"implementation": 1}))), "clone.implementation is not a string")


class CliTest(unittest.TestCase):
    def test_text_output_and_footer(self) -> None:
        code, out, err = call(["a.json"], {"a.json": data(example3(stated_address=EXAMPLE3))})
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        lines = out.splitlines()
        self.assertEqual(lines[0], "a.json address info: CREATE2 address " + EXAMPLE3 + " (init code hash 0xd4fd4e189132273036449fc9e11198c739161b4c0116a9a2dccdfa1c492006f1) (EIP-1014)")
        self.assertEqual(lines[2], "a.json address-match info: stated_address is the CREATE2 address (EIP-1014)")
        self.assertEqual(lines[-1], FOOTER)
        self.assertEqual(len(lines), 4)

    def test_exit_1_on_error(self) -> None:
        code, out, _ = call(["a.json", "b.json"], {"a.json": data(example3()), "b.json": data(example3(salt="0x01"))})
        self.assertEqual(code, 1)
        self.assertIn("b.json salt-length error: ", out)

    def test_input_error_exit_2(self) -> None:
        code, out, err = call(["a.json", "b.json", "c.json"], {"a.json": b"{", "b.json": data(example3(salt="0x01"))})
        self.assertEqual(code, 2)
        self.assertEqual(err, "a.json: input error: not valid JSON\nc.json: input error: cannot read file\n")
        self.assertIn("b.json salt-length error: ", out)
        self.assertEqual(out.splitlines()[-1], FOOTER)

    def test_usage_errors(self) -> None:
        for argv in ([], ["--json"], ["--json", "--json", "a.json"], ["-x", "a.json"], ["--help"]):
            code, out, err = call(argv, {"a.json": data(example3())})
            self.assertEqual((code, out, err), (2, "", USAGE + "\n"), argv)

    def test_json_output(self) -> None:
        code, out, err = call(["--json", "a.json", "b.json"], {"a.json": data(example3(stated_address=EXAMPLE3.lower()))})
        self.assertEqual(code, 2)
        self.assertEqual(err, "b.json: input error: cannot read file\n")
        doc = json.loads(out)
        self.assertEqual(sorted(doc), ["files", "not_checked"])
        self.assertEqual(doc["not_checked"], FOOTER)
        self.assertEqual([f["file"] for f in doc["files"]], ["a.json"])
        self.assertEqual([f["check"] for f in doc["files"][0]["findings"]], ["address", "hashcost", "address-match", "no-checksum"])
        self.assertEqual(sorted(doc["files"][0]["findings"][0]), ["check", "message", "severity", "source"])
        self.assertTrue(out.endswith("}\n"))


if __name__ == "__main__":
    unittest.main()
