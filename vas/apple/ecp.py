import dataclasses

@dataclasses.dataclass
class Version1ECP:
    tci: bytes

    def encode(self) -> bytes:
        return bytes([0x6A, 0x01, self.tci[0], self.tci[1], self.tci[2]])
