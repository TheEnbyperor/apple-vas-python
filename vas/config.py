import dataclasses
import enum
import typing
import hashlib
import cryptography.hazmat.primitives.asymmetric.ec
import cryptography.hazmat.primitives.serialization
from .apple import crypto, ecp


class AppleMode(enum.Enum):
    UrlOnly = 0
    FullVas = 1


class AppleTerminalCapabilities(enum.Enum):
    VasOrEmv = 0
    VasAndEmv = 1
    VasOnly = 2
    EmvOnly = 3

    @property
    def ecp(self) -> ecp.Version1ECP:
        return ecp.Version1ECP(bytes([0, 0, int(self.value)]))


@dataclasses.dataclass
class ApplePassConfig:
    pass_id: str
    merchant_url: typing.Optional[str]
    key_store: "crypto.KeyStore"
    __pash_hash: bytes

    def __init__(self, pass_id: str, merchant_url: typing.Optional[str] = None):
        self.pass_id = pass_id
        self.merchant_url = merchant_url
        self.__pash_hash = hashlib.sha256(pass_id.encode()).digest()
        self.key_store = crypto.KeyStore()

    @property
    def pass_hash(self):
        return self.__pash_hash


@dataclasses.dataclass
class AppleTerminalConfig:
    mode: AppleMode
    capabilities: AppleTerminalCapabilities
    passes: typing.List[ApplePassConfig]


@dataclasses.dataclass
class GoogleTerminalConfig:
    collector_id: int
    key_version: int
    private_key: cryptography.hazmat.primitives.asymmetric.ec.EllipticCurvePrivateKey

    @classmethod
    def load_private_key(cls, collector_id: int, key_version: int, key_pem: str):
        return cls(
            collector_id=collector_id,
            key_version=key_version,
            private_key=cryptography.hazmat.primitives.serialization.load_pem_private_key(key_pem.encode(), password=None)
        )
