"""
Server-side crypto module.
NOTE: The server intentionally does NOT perform any encryption/decryption.
All crypto happens on the client. This module is a placeholder to document that design decision.
"""
# The server stores:
#   - encrypted_data: AES-GCM ciphertext (server cannot decrypt, no key)
#   - encrypted_file_key: AES key wrapped with each user's RSA public key (server cannot unwrap)
#
# This ensures confidentiality against internal attackers with DB access.
