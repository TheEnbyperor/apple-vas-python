import typing
import dataclasses
import ber_tlv.tlv
from . import config, crypto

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
class FCI:
    implementation: bytes
    version: typing.Tuple[int, int]
    nonce: bytes
    capabilities: DeviceCapabilities

    @classmethod
    def parse(cls, data: bytes) -> "FCI":
        try:
            data = ber_tlv.tlv.Tlv.parse(data)
        except Exception as e:
            raise ValueError("Failed to parse FCI") from e

        fci = next(filter(lambda t: t[0] == 0x6F, data), None)
        if not fci:
            raise ValueError("Not an FCI")
        fci = fci[1]

        implementation = next(filter(lambda t: t[0] == 0x50, fci), None)
        version = next(filter(lambda t: t[0] == 0x9F21, fci), None)
        caps = next(filter(lambda t: t[0] == 0x9F23, fci), None)
        nonce = next(filter(lambda t: t[0] == 0x9F24, fci), None)
        if not implementation:
            raise ValueError("Invalid FCI - implementation ID not present")
        if not version:
            raise ValueError("Invalid FCI - version not present")
        if not caps:
            raise ValueError("Invalid FCI - capabilities not present")
        if not nonce:
            raise ValueError("Invalid FCI - nonce not present")

        if len(version) != 2:
            raise ValueError("Invalid FCI - invalid version")

        return cls(
            implementation=implementation[1],
            version=(version[1][0], version[1][1]),
            nonce=nonce[1],
            capabilities=DeviceCapabilities(caps[1]),
        )

@dataclasses.dataclass
class GetDataCommand:
    version: typing.Tuple[int, int]
    pass_hash: bytes
    capabilities: config.TerminalCapabilities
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
