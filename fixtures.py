"""Generate a fresh 100-key registry and 67 joint approvals for local testing."""
import hashlib
import json
from pathlib import Path
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, utils
from policy import N, Policy, u

def generate():
    keys = [(ec.generate_private_key(ec.SECP256K1()), mldsa.MLDSA65PrivateKey.generate())
            for _ in range(100)]
    registry = []
    digest = hashlib.sha256(b"CLAPQ/JRA-P/registry/v1\0" + u(len(keys), 2))
    for i, (ecsk, mlsk) in enumerate(keys, 1):
        q = ecsk.public_key().public_bytes(serialization.Encoding.X962,
                                          serialization.PublicFormat.CompressedPoint)
        pk = mlsk.public_key().public_bytes_raw()
        digest.update(u(i, 2) + q + pk)
        registry.append(dict(id=i, ecdsa_key=list(q), mldsa_key=list(pk)))
    s = dict(mode="joint", signers=list(range(1, 68)), epoch=1, threshold=67,
             consensus_message=list(b"JARA-SPFA standalone test"),
             registry_digest=list(digest.digest()))
    msg = Policy(s, registry).msg

    def sign(pair, message):
        ecsk, mlsk = pair
        alg = ec.ECDSA(hashes.SHA256())
        der = ecsk.sign(message, alg)
        ecsk.public_key().verify(der, message, alg)
        r, scalar = utils.decode_dss_signature(der)
        ml = mlsk.sign(message)
        mlsk.public_key().verify(ml, message)
        return u(r, 32) + u(min(scalar, N - scalar), 32) + ml

    approvals = b"".join(sign(pair, msg) for pair in keys[:67])
    for name, data in [("registry.json", json.dumps(registry).encode()),
                       ("statement.json", json.dumps(s).encode()),
                       ("approvals.bin", approvals),
                       ("other-message.bin", sign(keys[0], msg + b"\x01"))]:
        with Path(name).open("xb") as f:
            f.write(data)

if __name__ == "__main__":
    generate()
