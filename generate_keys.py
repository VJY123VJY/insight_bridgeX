from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import os

# Ensure keys directory exists
if not os.path.exists('keys'):
    os.makedirs('keys')

# Generate private key
private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
pem_private = private_key.private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.PKCS8,
    encryption_algorithm=serialization.NoEncryption()
)

# Generate public key
public_key = private_key.public_key()
pem_public = public_key.public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo
)

with open("keys/private_key.pem", "wb") as f: f.write(pem_private)
with open("keys/public_key.pem", "wb") as f: f.write(pem_public)

print("Keys generated in /keys folder.")