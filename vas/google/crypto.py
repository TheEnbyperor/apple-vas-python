import secrets
from cryptography.hazmat.primitives import hashes, hmac, ciphers
from cryptography.hazmat.primitives.kdf import hkdf
from cryptography.hazmat.primitives.ciphers import algorithms, modes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from .. import config, VASException
from . import data


class Session:
    def __init__(self, device_nonce: bytes, terminal_config: config.GoogleTerminalConfig):
        self.device_nonce = device_nonce
        self.config = terminal_config
        self.reader_nonce = secrets.token_bytes(32)
        self.reader_ephemeral_key = ec.generate_private_key(ec.SECP256R1())
        self.kdf_info = None

    def generate_crypto_params(self) -> data.CryptoParams:
        tbs_data = bytes([
            *self.reader_nonce,
            *self.device_nonce,
            *self.config.collector_id.to_bytes(4, "big"),
            *self.reader_ephemeral_key.public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint)
        ])
        nsc_signature = self.config.private_key.sign(tbs_data, ec.ECDSA(hashes.SHA256()))
        self.kdf_info = bytes([*tbs_data, *nsc_signature])
        return data.CryptoParams(
            reader_nonce=self.reader_nonce,
            auth_flag=1,
            reader_ephemeral_public_key=self.reader_ephemeral_key.public_key(),
            key_version=self.config.key_version,
            collector_id=self.config.collector_id,
            reader_signature=nsc_signature,
        )

    def decrypt_data(self, device_ephemeral_key: ec.EllipticCurvePublicKey, encrypted_data: bytes) -> bytes:
        shared_key = self.reader_ephemeral_key.exchange(ec.ECDH(), device_ephemeral_key)
        kdf = hkdf.HKDF(
            hashes.SHA256(), length=48, info=self.kdf_info,
            salt=device_ephemeral_key.public_bytes(Encoding.X962,PublicFormat.CompressedPoint),
        )
        keying_material = kdf.derive(shared_key)
        aes_key = keying_material[:16]
        hmac_key = keying_material[16:48]

        h = hmac.HMAC(hmac_key, hashes.SHA256())

        iv = bytes([*encrypted_data[:12], *(b"\x00" * 4)])
        ciphertext = encrypted_data[12:-32]
        hmac_to_verify = encrypted_data[-32:]

        h.update(encrypted_data[:-32])
        if hmac_to_verify != h.finalize():
            raise VASException("HMAC verification failed")

        cipher = ciphers.Cipher(algorithms.AES(aes_key), modes.CTR(iv))
        decrypter = cipher.decryptor()
        decrypted_data = decrypter.update(ciphertext) + decrypter.finalize()
        return decrypted_data
