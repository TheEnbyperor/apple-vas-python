import dataclasses
import enum
import typing
import hashlib
from . import crypto, ecp

class Mode(enum.Enum):
    UrlOnly = 0
    FullVas = 1

class TerminalCapabilities(enum.Enum):
    VasOrEmv = 0
    VasAndEmv = 1
    VasOnly = 2
    EmvOnly = 3

    @property
    def ecp(self) -> ecp.Version1ECP:
        return ecp.Version1ECP(bytes([0, 0, int(self.value)]))

@dataclasses.dataclass
class PassConfig:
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
class TerminalConfig:
    mode: Mode
    capabilities: TerminalCapabilities
    passes: typing.List[PassConfig]