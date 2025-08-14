import enum
import dataclasses
import typing
from .. import apdu, config, VASException
from . import commands


class VASResultType(enum.Enum):
    WaitingForActivation = enum.auto()
    WaitingForInteraction = enum.auto()
    NoPassesAvailable = enum.auto()
    Success = enum.auto()


@dataclasses.dataclass
class VASResult:
    pass_config: config.ApplePassConfig
    result_type: VASResultType
    vas_data: typing.Optional[commands.GetDataResponse]


class Client:
    def __init__(self, terminal: apdu.Terminal, terminal_config: config.AppleTerminalConfig, fci_data: commands.AppleFCI):
        self.terminal = terminal
        self.terminal_config = terminal_config
        self.fci = fci_data

    def do_exchange(self, ):
        if self.fci.version != (1, 0):
            raise VASException(f"Unsupported VAS version: {self.fci.version}")
        if not self.fci.capabilities.vas_supported:
            raise VASException("VAS not supported by device")
        if not self.fci.capabilities.vas_enabled:
            raise VASException("VAS not enabled on device")

        for res in self.get_data():
            if res.result_type == VASResultType.Success and res.vas_data:
                yield res.vas_data.cryptogram.decrypt(res.pass_config)

    def get_data(self) -> typing.Generator[VASResult]:
        for i, p in enumerate(self.terminal_config.passes):
            command = commands.GetDataCommand(
                version=(1, 0),
                pass_hash=p.pass_hash,
                capabilities=self.terminal_config.capabilities,
                final_command=(i + 1) == len(self.terminal_config.passes),
                merchant_url=p.merchant_url
            )
            res = self.terminal.transmit(apdu.RequestAPDU(
                instruction_class=0x80, instruction=0xCA, p1=0x01, p2=int(self.terminal_config.mode.value),
                data=command.encode(), expected_response_length=256
            ))
            if res.sw1 == 0x62 and res.sw2 == 0x87:
                yield VASResult(
                    pass_config=p,
                    result_type=VASResultType.WaitingForActivation,
                    vas_data=None,
                )
            elif res.sw1 == 0x69 and res.sw2 == 0x84:
                yield VASResult(
                    pass_config=p,
                    result_type=VASResultType.WaitingForInteraction,
                    vas_data=None,
                )
            elif res.sw1 == 0x6A and res.sw2 == 0x83:
                yield VASResult(
                    pass_config=p,
                    result_type=VASResultType.NoPassesAvailable,
                    vas_data=None,
                )
            elif res.sw1 == 0x90 and res.sw2 == 0x00:
                if res.data:
                    try:
                        d = commands.GetDataResponse.parse(res.data)
                    except ValueError as e:
                        raise VASException("Failed to parse data response") from e
                else:
                    d = None
                yield VASResult(
                    pass_config=p,
                    result_type=VASResultType.Success,
                    vas_data=d,
                )
            else:
                raise VASException(f"Unexpected response from device: {res.sw1:02X} {res.sw2:02X}")