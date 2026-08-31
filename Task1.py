import os
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
public_key = private_key.public_key()

open("private.pem", "wb").write(
    private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()
    )
)

open("public.pem", "wb").write(
    public_key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo
    )
)

message = open("message.txt", "rb").read()
aes_key = AESGCM.generate_key(bit_length=256)
nonce = os.urandom(12)

encrypted_message = AESGCM(aes_key).encrypt(nonce, message, None)
open("encrypted_message.bin", "wb").write(nonce + encrypted_message)

encrypted_key = public_key.encrypt(
    aes_key,
    padding.OAEP(
        mgf=padding.MGF1(hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)

open("aes_key_encrypted.bin", "wb").write(encrypted_key)

aes_key = private_key.decrypt(
    encrypted_key,
    padding.OAEP(
        mgf=padding.MGF1(hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)

data = open("encrypted_message.bin", "rb").read()
message = AESGCM(aes_key).decrypt(data[:12], data[12:], None)

open("decrypted_message.txt", "wb").write(message)

print("Encryption and decryption completed successfully.")