#!/usr/bin/env python3
"""x25519_dh - X25519 key exchange (Curve25519)."""
import argparse, secrets, sys

P = 2**255 - 19
A24 = 121665

def clamp(k):
    k = bytearray(k)
    k[0] &= 248; k[31] &= 127; k[31] |= 64
    return bytes(k)

def mod_inv(a, p=P):
    return pow(a, p - 2, p)

def x25519_scalar_mult(k_bytes, u):
    k = int.from_bytes(k_bytes, "little")
    x_1 = u; x_2 = 1; z_2 = 0; x_3 = u; z_3 = 1; swap = 0
    for t in range(254, -1, -1):
        k_t = (k >> t) & 1
        swap ^= k_t
        x_2, x_3 = (x_3, x_2) if swap else (x_2, x_3)
        z_2, z_3 = (z_3, z_2) if swap else (z_2, z_3)
        swap = k_t
        A = (x_2 + z_2) % P; AA = (A * A) % P
        B = (x_2 - z_2) % P; BB = (B * B) % P
        E = (AA - BB) % P
        C = (x_3 + z_3) % P; D = (x_3 - z_3) % P
        DA = (D * A) % P; CB = (C * B) % P
        x_3 = pow(DA + CB, 2, P)
        z_3 = (x_1 * pow(DA - CB, 2, P)) % P
        x_2 = (AA * BB) % P
        z_2 = (E * (AA + A24 * E)) % P
    x_2, x_3 = (x_3, x_2) if swap else (x_2, x_3)
    z_2, z_3 = (z_3, z_2) if swap else (z_2, z_3)
    return (x_2 * mod_inv(z_2)) % P

def main():
    p = argparse.ArgumentParser(description="X25519 key exchange")
    p.add_argument("--demo", action="store_true", default=True)
    a = p.parse_args()
    # Alice
    alice_priv = clamp(secrets.token_bytes(32))
    alice_pub = x25519_scalar_mult(alice_priv, 9)
    # Bob
    bob_priv = clamp(secrets.token_bytes(32))
    bob_pub = x25519_scalar_mult(bob_priv, 9)
    # Shared secrets
    alice_shared = x25519_scalar_mult(alice_priv, bob_pub)
    bob_shared = x25519_scalar_mult(bob_priv, alice_pub)
    print(f"Alice pub:    {alice_pub:064x}")
    print(f"Bob pub:      {bob_pub:064x}")
    print(f"Alice shared: {alice_shared:064x}")
    print(f"Bob shared:   {bob_shared:064x}")
    print(f"Match: {alice_shared == bob_shared}")

if __name__ == "__main__": main()
