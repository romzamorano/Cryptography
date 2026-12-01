# Examples

| File | What it shows | How to run (from the repository root) |
|---|---|---|
| `example_session.py` | The complete use of the vault without the menu: three users, key exchange with fingerprint confirmation, sending to two recipients, the six verification steps, and failure handling (tampered copy, replay, wrong sender) | `python examples/example_session.py` |
| `demo.py` | Guided, interactive tour of the cryptography used in the D4 presentation (encryption, sharing, tampering, signatures, key management) | `python examples/demo.py` |
| `sample_document.txt` | File used by `example_session.py` | — |

`example_session.py` works in a temporary folder that is deleted at the end; use `--home my_folder` to keep the users, keystores and packages it creates and open them later with `python vault_cli.py --home my_folder`.

Both scripts add `src/` to the import path, so they also run before installing the project.
