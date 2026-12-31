"""CLI for the standalone joint proof, profile 119."""
import argparse
import os
from pathlib import Path
from jsp_public import engine, load, need, parse, u

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("mode", choices=["prove", "verify"])
    ap.add_argument("count", type=int, choices=range(1, 68), metavar="N")
    ap.add_argument("packet", type=Path)
    ap.add_argument("--partial", action="store_true", help="explicitly allow fewer than 67")
    args = ap.parse_args()
    n = args.count
    if n < 67 and not args.partial:
        ap.error("below quorum: pass --partial for a partial certificate")
    for option in ("COUNT_ONLY", "WARM", "SECOND", "ROWS_V3", "PLAN"):
        os.environ.pop(option, None)
    os.environ.update(PAD_ID="1", FUSE="1", PACK_PAR="1", STREAM="1", RELEASE_BIG="1")
    os.environ.setdefault("WORKERS", str(min(n, 6)))
    os.environ.setdefault("RAYON_NUM_THREADS", "6")
    if args.mode == "prove":
        from prover import assemble
        os.environ.update(PLAN="1", ROWS_V3=str(n))
        if n >= 32:
            os.environ.setdefault("JSP_SCRATCH", "/tmp")
        prefix, public, witness = assemble(n)
        proof = engine("prove", n, "jsp", public, witness)
        need(proof, "empty proof")
        with args.packet.open("xb") as f:
            f.write(prefix + u(len(proof), 4) + proof)
        print("wrote", args.packet)
    else:
        statement = load("statement.json")
        statement["signers"] = statement["signers"][:n]
        policy, public, proof = parse(statement, load("registry.json"), args.packet.read_bytes(),
                                      "partial-ok" if args.partial else "quorum")
        need(policy.n == n, "signer count")
        need(engine("verify", n, "jsp", public, proof) == b"", "unexpected output")
        print("verified", "quorum" if n >= policy.threshold else "partial", n)

if __name__ == "__main__":
    main()
