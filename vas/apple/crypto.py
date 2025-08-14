import hashlib
import dataclasses
import datetime
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePublicKey, SECP256R1
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.x963kdf import X963KDF
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from .. import config, VASException


class KeyStore:
    def __init__(self):
        self.keys = {}

    def load_key(self, key_pem):
        key = load_pem_private_key(key_pem.encode(), password=None)
        public_key = key.public_key()
        key_id = hashlib.sha256(public_key.public_numbers().x.to_bytes(32, "big")).digest()[:4]
        self.keys[key_id] = key

@dataclasses.dataclass
class DeviceData:
    timestamp: datetime.datetime
    payload: str

@dataclasses.dataclass
class VASCryptogram:
    device_key_id: bytes
    device_public_key: bytes
    encrypted_data: bytes

    @classmethod
    def parse(cls, data: bytes) -> "VASCryptogram":
        return cls(
            device_key_id=data[0:4],
            device_public_key=data[4:36],
            encrypted_data=data[36:],
        )

    @staticmethod
    def _create_shared_data(version: int, pass_config: "config.ApplePassConfig") -> bytes:
        if version == 1:
            return b"ApplePay encrypted VAS data"
        elif version == 2:
            return bytes([
                0x0D,
                *"id-aes256-GCM".encode("ascii"),
                *"ApplePay encrypted VAS data".encode("ascii"),
                *pass_config.pass_hash
            ])
        else:
            raise NotImplementedError(f"Unsupported VAS cryptography version: {version}")

    @staticmethod
    def _create_additional_authentication_data(version: int, pass_config: "config.ApplePassConfig") -> bytes:
        if version == 1:
            return pass_config.pass_hash
        elif version == 2:
            return b""
        else:
            raise NotImplementedError(f"Unsupported VAS cryptography version: {version}")

    def decrypt(self, pass_config: "config.ApplePassConfig") -> "DeviceData":
        if self.device_key_id not in pass_config.key_store.keys:
            raise VASException("Key not present")

        reader_private_key = pass_config.key_store.keys[self.device_key_id]
        device_public_key = EllipticCurvePublicKey.from_encoded_point(
            SECP256R1(), b"\x02" + self.device_public_key
        )
        shared_secret_key = reader_private_key.exchange(ec.ECDH(), device_public_key)

        device_data = None
        for version in (2, 1):
            derived_key = X963KDF(
                algorithm=hashes.SHA256(),
                length=32,
                sharedinfo=self._create_shared_data(version, pass_config)
            ).derive(shared_secret_key)
            try:
                device_data = AESGCM(derived_key).decrypt(
                    b"\x00" * 16, bytes(self.encrypted_data),
                    self._create_additional_authentication_data(version, pass_config)
                )
            except InvalidTag:
                continue
            else:
                break

        if device_data is None:
            raise VASException("Failed to decrypt VAS cryptogram")

        timestamp, payload = device_data[:4], device_data[4:]
        timestamp = datetime.datetime(year=2001, month=1, day=1, tzinfo=datetime.timezone.utc) \
                    + datetime.timedelta(seconds=int.from_bytes(timestamp, "big"))
        return DeviceData(
            timestamp=timestamp,
            payload=payload.decode("utf-8"),
        )