# JARA–SPFA

Standalone research source for one nonrecursive joint ECDSA-secp256k1 and ML-DSA-65 proof. The Rust circuit uses the JSP1 transcript and Binius64 profile 119. Public verification needs the statement, registry and proof packet. The prover also needs the original signature pairs.

## Build

Use Linux x86-64 with Git, Rust 1.99.1 via rustup, GCC, OpenSSL 3.5 with development headers and Python 3.14. Build on the machine that runs the engine because it uses native CPU instructions. The build downloads [Binius64 at 487127b4](https://github.com/binius-zk/binius64/tree/487127b4af96f5d0c0bf2c960fcd0c706ef13b11), applies the standalone backend changes and builds the engine and native signature checker. Third-party Binius code is covered by BINIUS-LICENSE.txt.

~~~sh
sh build.sh
~~~

Set BINIUS_SOURCE to a local Git URL containing the pinned revision if preferred. Set CPPFLAGS for nonstandard OpenSSL headers. The build writes its binaries under build/ and uses a separate temporary upstream checkout.

## Generate test inputs and run

The optional fixture generator requires Python cryptography with ML-DSA support. Run in an empty working directory. It generates fresh keys and approvals, without writing private keys to disk.

~~~sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
mkdir demo
cd demo
../.venv/bin/python ../fixtures.py
python3 ../jsp.py prove 1 one.jsp --partial
python3 ../jsp.py verify 1 one.jsp --partial
python3 ../tests.py
~~~

For a full quorum use the following commands in the same demo directory. Large runs require substantial RAM and Linux temporary storage. Set JSP_SCRATCH to a suitable filesystem supporting O_TMPFILE.

~~~sh
python3 ../jsp.py prove 67 quorum.jsp
python3 ../jsp.py verify 67 quorum.jsp
~~~

The CLI takes the first N IDs from statement.json in canonical order. Counts below 67 require explicit partial mode. A partial certificate does not authorize a quorum. Pin the expected statement and registry independently of the packet. The fixed policy uses 100 registered validators and a threshold of 67. Each approval is a 64-byte low-s ECDSA pair followed by a 3,309-byte ML-DSA-65 signature. The signing context includes the epoch, threshold, registry digest and length-delimited consensus message.

## Source layout

- jaraspfa.rs contains the joint circuit, authentication and proof engine.
- backend.patch, Cargo.lock, spill.c and build.sh prepare the pinned backend.
- policy.py, linear.py and projection.py implement public inputs, polynomial operations, projection and fusion.
- prover.py and standard.c handle witness preparation and native signature checks.
- jsp_public.py reconstructs the public statement and calls the proof verifier.
- jsp.py, fixtures.py and tests.py provide the CLI and local correctness checks.

This is research code. No production security or quantum knowledge-security certification is implied. Generated signatures, proofs, keys, build outputs and research results are excluded from the repository.
