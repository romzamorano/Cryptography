#!/usr/bin/env python3
"""
Example session (non-interactive) - the complete use of the vault in one script.

It uses the same application layer as the interactive menu (vault.app.VaultApp):

  1. Alice, Bob and Carol create their users (keys stored encrypted).
  2. They exchange public keys and confirm the fingerprints.
  3. Alice sends examples/sample_document.txt to Bob and Carol.
  4. Bob and Carol receive it: the six verification steps are printed.
  5. Failure handling: a tampered copy, a replayed package and a non-recipient are rejected.

Usage (from the repository root):
    python examples/example_session.py                 # temporary folder, deleted at the end
    python examples/example_session.py --home my_dir   # keep the users and packages in my_dir

The passwords below are for this example only.
"""
import argparse
import base64
import json
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))   # runs even before "pip install -r requirements.txt"

from vault.app import VaultApp  # noqa: E402
from vault.errors import VaultError  # noqa: E402
from vault.keystore import DEFAULT_ITERATIONS, MIN_ITERATIONS  # noqa: E402

SAMPLE = os.path.join(ROOT, "examples", "sample_document.txt")
PASSWORDS = {"Alice": "alice example passphrase", "Bob": "bob example passphrase",
             "Carol": "carol example passphrase"}


def run(home: str, iterations: int = DEFAULT_ITERATIONS, min_iterations: int = MIN_ITERATIONS, out=print) -> dict:
    """Runs the whole example in `home` and returns a summary (used by the tests)."""
    app = VaultApp(home, iterations, min_iterations)
    summary = {"received": {}, "rejected": {}}

    def show(step):
        out(f"    [{'OK' if step.ok else 'FAIL'}] {step.number}/{step.total} {step.text}")

    out("1. Creating users (private keys are stored only encrypted)")
    for name, password in PASSWORDS.items():
        fps = app.create_user(name, password)
        out(f"    {name}: encryption {fps['encryption'][:21]}...  signing {fps['signing'][:23]}...")

    out("2. Exchanging public keys (fingerprints confirmed out of band)")
    for user in ("Bob", "Carol"):
        app.import_contact("Alice", app.bundle_path(user), *app.fingerprints(user).values())
        app.import_contact(user, app.bundle_path("Alice"), *app.fingerprints("Alice").values())
    out("    Alice <-> Bob, Alice <-> Carol")

    out("3. Alice sends sample_document.txt to Bob and Carol")
    package = app.send_file("Alice", PASSWORDS["Alice"], SAMPLE, ["Bob", "Carol"], progress=show)
    summary["package"] = package

    for user in ("Bob", "Carol"):
        out(f"4. {user} receives the package")
        saved = app.receive_file(user, PASSWORDS[user], package, "Alice", progress=show)
        with open(saved, "rb") as f:
            summary["received"][user] = f.read()
        out(f"    saved in {os.path.relpath(saved, home)}")

    out("5. Failure handling")
    with open(package, "rb") as f:
        container = json.loads(f.read())
    raw = bytearray(base64.b64decode(container["ciphertext"]))
    raw[0] ^= 1
    container["ciphertext"] = base64.b64encode(bytes(raw)).decode()
    tampered = os.path.join(app.shared_dir, "tampered_copy.vault")
    with open(tampered, "w") as f:
        json.dump(container, f)

    attempts = {
        "tampered": lambda: app.receive_file("Bob", PASSWORDS["Bob"], tampered, "Alice"),
        "replayed": lambda: app.receive_file("Bob", PASSWORDS["Bob"], package, "Alice"),
        "wrong_sender": lambda: app.receive_file("Carol", PASSWORDS["Carol"], package, "Carol"),
    }
    labels = {"tampered": "One bit of the ciphertext flipped", "replayed": "Same package delivered again",
              "wrong_sender": "Carol expects it from herself"}
    for key, attempt in attempts.items():
        try:
            attempt()
            out(f"    [FAIL] {labels[key]}: ACCEPTED (unexpected)")
        except VaultError as e:
            summary["rejected"][key] = type(e).__name__
            out(f"    [OK] {labels[key]}: rejected -> {type(e).__name__}: {e}")
    return summary


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Non-interactive example of the Secure Digital Document Vault")
    parser.add_argument("--home", help="data folder to keep the result (default: a temporary folder)")
    args = parser.parse_args(argv)
    home = args.home or tempfile.mkdtemp(prefix="vault-example-")
    if args.home and os.path.exists(os.path.join(home, "users")):
        print(f"{home} already has users: choose an empty folder.")
        return 1
    try:
        summary = run(home)
        ok = summary["received"].get("Bob") == summary["received"].get("Carol") and len(summary["rejected"]) == 3
        print("\nResult:", "everything worked as expected." if ok else "UNEXPECTED RESULT.")
        return 0 if ok else 1
    finally:
        if not args.home:
            shutil.rmtree(home, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
