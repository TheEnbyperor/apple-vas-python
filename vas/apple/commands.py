import dataclasses
import typing
import ber_tlv.tlv
from .. import config
from . import crypto

class DeviceCapabilities:
    _caps: bytes

    def __init__(self, caps):
        self._caps = caps

    @property
    def vas_enabled(self):
        return bool(self._caps[3] & 0b0001000)

    @property
    def vas_supported(self):
        return bool(self._caps[3] & 0b0000100)

    def __repr__(self):
        return f"Capabilities(vas_enabled={self.vas_supported}, vas_supported={self.vas_supported}"


@dataclasses.dataclass
class AppleFCI:
    version: typing.Tuple[int, int]
    nonce: bytes
    capabilities: DeviceCapabilities



@dataclasses.dataclass
class GetDataCommand:
    version: typing.Tuple[int, int]
    pass_hash: bytes
    capabilities: config.AppleTerminalCapabilities
    final_command: bool
    merchant_url: typing.Optional[str]

    def encode(self) -> bytes:
        elms = {
            0x9F22: bytes([self.version[0], self.version[1]]),
            0x9F25: self.pass_hash,
            0x9f28: bytes([0, 0, 0, 0]),
            0x9f26: bytes([0, 0, 0, int(self.capabilities.value) | (0 if self.final_command else 128)]),
        }
        if self.merchant_url:
            elms[0x9f29] = self.merchant_url.encode()
        return ber_tlv.tlv.Tlv.build(elms)


@dataclasses.dataclass
class GetDataResponse:
    cryptogram: crypto.VASCryptogram
    mobile_token: typing.Optional[bytes]

    @classmethod
    def parse(cls, data: bytes) -> "GetDataResponse":
        try:
            data = ber_tlv.tlv.Tlv.parse(data)
        except Exception as e:
            raise ValueError("Failed to parse VAS data") from e

        data = next(filter(lambda t: t[0] == 0x70, data), None)
        if not data:
            raise ValueError("Not a VAS data response")
        data = data[1]

        cryptogram = next(filter(lambda t: t[0] == 0x9F27, data), None)
        mobile_token = next(filter(lambda t: t[0] == 0x9F2A, data), None)
        if not cryptogram:
            raise ValueError("Invalid VAS data - cryptogram not present")

        return cls(
            cryptogram=crypto.VASCryptogram.parse(cryptogram[1]),
            mobile_token=mobile_token[1] if mobile_token else None,
        )
