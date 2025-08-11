import enum
import dataclasses
import typing
from . import VASException, commands, config, apdu


class VASResultType(enum.Enum):
    WaitingForActivation = enum.auto()
    WaitingForInteraction = enum.auto()
    NoPassAvailable = enum.auto()
    Success = enum.auto()


@dataclasses.dataclass
class VASResult:
    pass_config: config.PassConfig
    result_type: VASResultType
    vas_data: typing.Optional[commands.GetDataResponse]


class VASClient:
    def __init__(self, terminal: apdu.Terminal, terminal_config: config.TerminalConfig):
        self.terminal = terminal
        self.config = terminal_config

    def select_application(self) -> commands.FCI:
        res = self.terminal.transmit(apdu.RequestAPDU(
            instruction_class=0x00, instruction=0xA4, p1=0x04, p2=0x00,
            data=b"OSE.VAS.01", expected_response_length=256
        ))
        if not res.is_success():
            raise VASException("Failed to select VAS application")
        try:
            fci = commands.FCI.parse(res.data)
        except ValueError as e:
            raise VASException("Failed to parse select response") from e
        if fci.implementation != b"ApplePay":
            raise VASException(f"Unsupported VAS implementation: {fci.implementation}")
        if fci.version != (1, 0):
            raise VASException(f"Unsupported VAS version: {fci.version}")
        if not fci.capabilities.vas_supported:
            raise VASException("VAS not supported by device")
        if not fci.capabilities.vas_enabled:
            raise VASException("VAS not enabled on device")
        return fci

    def get_data(self) -> typing.List[VASResult]:
        out = []
        for i, p in enumerate(self.config.passes):
            command = commands.GetDataCommand(
                version=(1, 0),
                pass_hash=p.pass_hash,
                capabilities=self.config.capabilities,
                final_command=(i + 1) == len(self.config.passes),
                merchant_url=p.merchant_url
            )
            res = self.terminal.transmit(apdu.RequestAPDU(
                instruction_class=0x80, instruction=0xCA, p1=0x01, p2=int(self.config.mode.value),
                data=command.encode(), expected_response_length=256
            ))
            if res.sw1 == 0x62 and res.sw2 == 0x87:
                out.append(VASResult(
                    pass_config=p,
                    result_type=VASResultType.WaitingForActivation,
                    vas_data=None,
                ))
            elif res.sw1 == 0x69 and res.sw2 == 0x84:
                out.append(VASResult(
                    pass_config=p,
                    result_type=VASResultType.WaitingForInteraction,
                    vas_data=None,
                ))
            elif res.sw1 == 0x6A and res.sw2 == 0x83:
                out.append(VASResult(
                    pass_config=p,
                    result_type=VASResultType.NoPassAvailable,
                    vas_data=None,
                ))
            elif res.sw1 == 0x90 and res.sw2 == 0x00:
                try:
                    d = commands.GetDataResponse.parse(res.data)
                except ValueError as e:
                    raise VASException("Failed to parse data response") from e
                out.append(VASResult(
                    pass_config=p,
                    result_type=VASResultType.Success,
                    vas_data=d,
                ))
            else:
                raise VASException(f"Unexpected response from device: {res.sw1:02X} {res.sw2:02X}")
        return out