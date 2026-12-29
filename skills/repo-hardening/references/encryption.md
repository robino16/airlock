# Envelope encryption for user data

Recommend it when an app first stores private user data: files, chats, documents, notes. It is a design choice, so it is cheapest from the start; in an existing system it is a migration, its own part, offered once.

Disk encryption from Azure or AWS protects stolen disks, not a database dump, a leaked backup, or a read through SQL injection. Envelope encryption does: the tables hold only ciphertext, and the keys to read it are in a key vault the attacker also has to reach.

## How it works

- Each owner has a **data encryption key (DEK)**, random and 256 bits. The data is encrypted with it.
- The DEK is stored **wrapped** (encrypted) by a **master key** that never leaves Azure Key Vault, AWS KMS, or Google Cloud KMS. The app reaches the vault with a managed identity, not a secret.
- The owner fits the data: a user for private chats and files, a group, project, or tenant for shared data. Public data needs no DEK.

## The walls between users

1. **Load the DEK for the signed-in user** (or their group), from the authenticated identity. Never pick the key from an owner ID stored in the record you are about to decrypt.
2. **Bind each ciphertext to its owner and record** with AES-GCM associated data. A row returned for the wrong user, or moved between rows, then fails to decrypt instead of leaking.
3. **Decryption failure is an error, never empty data or a fallback.** Log it once, without the data (see [error-handling.md](error-handling.md)).

## Python sketch

AES-GCM from the `cryptography` package, checked as any other package. Wrapping and unwrapping go through the vault's client, such as `CryptographyClient.wrap_key` and `unwrap_key` for Azure Key Vault.

```python
import json
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def _bound_to(owner_id: str, record_id: str) -> bytes:
    return json.dumps([owner_id, record_id]).encode()  # unambiguous, unlike "a:b"


def encrypt(user: AuthenticatedUser, record_id: str, plaintext: bytes) -> bytes:
    nonce = os.urandom(12)  # never reuse a nonce with the same key
    return nonce + AESGCM(dek_for(user)).encrypt(nonce, plaintext, _bound_to(user.id, record_id))


def decrypt(user: AuthenticatedUser, record_id: str, blob: bytes) -> bytes:
    # Raises InvalidTag for another user's data, a moved row, or tampering.
    return AESGCM(dek_for(user)).decrypt(blob[:12], blob[12:], _bound_to(user.id, record_id))
```

`dek_for(user)` loads the wrapped DEK stored for `user.id`, unwraps it with the vault, and keeps it in memory for a few minutes, so each request does not call the vault. A new user gets `AESGCM.generate_key(bit_length=256)`, wrapped and stored with the master key's version.

## Operations

- **Rotate** the master key by re-wrapping the DEKs; the data stays as it is.
- **Delete a user** by deleting their DEK: their data becomes unreadable everywhere, backups included.
- **Turn on soft-delete and purge protection** on the vault. Losing the master key loses all data.
- **Decide on search early.** Encrypted fields cannot be searched, sorted, or indexed in the database.
- It does not protect against a compromised app, which can reach the vault. It limits what a leak of the data store exposes.

## Tests

Encryption is critical code: recommend tests, in the project's test setup, for what must be refused: user B cannot decrypt user A's record, a ciphertext moved to another record fails, a changed byte fails, and a missing DEK raises an error.
