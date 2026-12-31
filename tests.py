"""Run in the fixture directory after generating a single-signer proof."""
import os
from pathlib import Path
import subprocess
import unittest
import jsp_public as j

class StandaloneTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.statement = j.load("statement.json")
        cls.statement["signers"] = cls.statement["signers"][:1]
        cls.registry = j.load("registry.json")
        cls.packet = Path("one.jsp").read_bytes()

    def test_public_replay(self):
        p, public, proof = j.parse(self.statement, self.registry, self.packet, "partial-ok")
        self.assertEqual(j.engine("verify", p.n, "jsp", public, proof), b"")

    def test_policy(self):
        with self.assertRaises(ValueError):
            j.parse(self.statement, self.registry, self.packet, "quorum")
        i = self.statement["signers"][0]
        for fields in (dict(epoch=self.statement["epoch"] + 1), dict(threshold=1),
                       dict(signers=[i, i]), dict(consensus_message=[0]),
                       dict(mode="other"), dict(registry_digest=[0] * 32)):
            with self.subTest(field=list(fields)[0]), self.assertRaises(ValueError):
                j.parse(dict(self.statement, **fields), self.registry, self.packet, "partial-ok")

    def test_truncation(self):
        with self.assertRaises(ValueError):
            j.parse(self.statement, self.registry, self.packet[:-1], "partial-ok")

    def test_altered_proof(self):
        p, public, proof = j.parse(self.statement, self.registry, self.packet, "partial-ok")
        bad = proof[:-1] + bytes([proof[-1] ^ 1])
        with self.assertRaisesRegex(ValueError, "engine verify"):
            j.engine("verify", p.n, "jsp", public, bad)

    def test_original_signature_checks(self):
        from prover import fixture
        p, _, votes = fixture(1)
        sig = votes[0]
        ec, ml = p.keys[p.ids[0]]
        exe = Path(__file__).resolve().parent / "build/standard"
        for pos in (0, 96):
            changed = bytearray(sig)
            changed[pos] ^= 1
            body = b"\x01" + j.u(len(p.msg), 2) + p.msg + ec + changed[:64] + ml + changed[64:]
            result = subprocess.run([exe], input=body, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"standard verification failed", result.stderr)

if __name__ == "__main__":
    os.environ.update(PAD_ID="1", FUSE="1", PACK_PAR="1", STREAM="1", RELEASE_BIG="1")
    unittest.main()
