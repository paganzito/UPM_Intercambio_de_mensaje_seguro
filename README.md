# Secure Secret Exchange with Bash and OpenSSL

This script simulates a secure message exchange between a sender and receiver.
It uses Diffie–Hellman (2048 bits) to derive a shared key, generates AES-256-CBC encryption and HMAC-SHA256 authentication keys, encrypts a secret file, verifies integrity, and safely decrypts it.
