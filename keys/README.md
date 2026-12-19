# Index signing keys

`index.json.sig` is an ed25519 signature over `b"plecost-index-v1\n" + <exact index.json bytes>`.

- One file per trusted public key: `index-signing-<key_id>.pub`, containing the base64 of the raw 32-byte
  public key on a single line. `key_id` = `sha256(raw public key).hexdigest()[:16]`
  (a test asserts that the file name and content agree).
- Only public keys live here. The private key (PKCS8 PEM) is never committed: it lives in the
  `PLECOST_DB_SIGNING_KEY` GitHub secret and in the maintainer's password manager. Never regenerate it.
- Rotation: add the new `.pub`, ship a plecost release trusting both keys, then sign with both, then drop the old one.
