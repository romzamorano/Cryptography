# Architecture diagrams

| Diagram | Shows |
|---|---|
| [`architecture.png`](architecture.png) | Components, local data and trust boundaries (trusted device vs. untrusted storage / channel) |
| [`aes_gcm_ghash.png`](aes_gcm_ghash.png) | How AES-256-GCM works inside: counter-mode encryption and GHASH authentication of the AAD and ciphertext (D2) |
| [`hybrid_encryption.png`](hybrid_encryption.png) | How one file is encrypted once (AES-256-GCM) and its key wrapped per recipient (ECDH + HKDF + AES-GCM), then signed (Ed25519) |
| [`send_flow.png`](send_flow.png) | The 4 steps of sending a file |
| [`receive_flow.png`](receive_flow.png) | The 6 checks of receiving a file and the fail-closed exits |
| [`key_lifecycle.png`](key_lifecycle.png) | States of own keys (keystore) and contacts' keys (trust store) |
