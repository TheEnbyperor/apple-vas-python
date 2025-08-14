import enum
import dataclasses
import typing
import ndef
import zlib
from .. import apdu, config, VASException
from . import data, session, crypto

class SmartTapResultType(enum.Enum):
    UnknownCollector = enum.auto()
    UnlockRequired = enum.auto()
    NoPassesAvailable = enum.auto()
    WaitingForSelection = enum.auto()
    Success = enum.auto()


@dataclasses.dataclass
class SmartTapResult:
    result: SmartTapResultType
    ready_for_payment: bool = False
    has_pases: bool = False
    pre_signed_auth: bool = False
    values: typing.List[data.ServiceValue] = dataclasses.field(default_factory=list)


class Client:
    VERSION = 1

    def __init__(self, terminal: apdu.Terminal, terminal_config: config.GoogleTerminalConfig, fci_data: data.GoogleFCI):
        self.terminal = terminal
        self.terminal_config = terminal_config
        self.fci = fci_data
        self.session = session.SmartTapSession()

    def do_exchange(self) -> SmartTapResult:
        if not self.fci.transaction_mode.pass_enabled:
            raise VASException("Smart Tap disabled")

        skip_second_select = False
        device_nonce = None
        application = None

        if not self.fci.directory:
            if self.fci.version != self.VERSION:
                raise VASException(f"Unsupported Smart Tap version: {self.fci.version}")
        else:
            applications = list(filter(
                lambda a: ((a.min_version <= self.VERSION) if a.min_version is not None else False)
                          and ((a.max_version >= self.VERSION) if a.max_version is not None else False),
                self.fci.directory
            ))
            applications.sort(key=lambda a: a.priority)
            if not applications:
                raise VASException("No compatible Smart Tap applications found")
            application = applications[0]
            if application.capabilities:
                if not application.capabilities.vas_support:
                    raise VASException("VAS not supported by application")
                if application.capabilities.skip_second_select:
                    device_nonce = application.device_nonce
                    skip_second_select = True

        if not skip_second_select:
            res = self.terminal.transmit(apdu.RequestAPDU(
                instruction_class=0x00, instruction=0xA4, p1=0x04, p2=0x00,
                data=application.aid, expected_response_length=256
            ))
            if not res.is_success():
                raise VASException(f"Failed to select Smart Tap application, unexpected response {res.sw1:02X} {res.sw2:02X}")
            if len(res.data) < 4:
                raise VASException("Failed to select Smart Tap application, not enough data")

            min_version = int.from_bytes(res.data[0:2], "big")
            max_version = int.from_bytes(res.data[2:4], "big")

            if not min_version <= self.VERSION <= max_version:
                raise VASException(f"Unsupported Smart Tap version range: {min_version}-{max_version}")
            mdn = list(ndef.message_decoder(res.data[4:]))
            if len(mdn) != 1:
                raise VASException("Invalid mobile device nonce response")
            mdn = mdn[0]
            if not isinstance(mdn, data.MobileDeviceNonce):
                raise VASException("Invalid mobile device nonce response")
            device_nonce = mdn.nonce

        try:
            crypto_session = crypto.Session(
                device_nonce=device_nonce,
                terminal_config=self.terminal_config,
            )

            ngr = b"".join(ndef.message_encoder([data.NegotiateSecureChannelRequest(
                version=1,
                session=self.session.next_request(),
                crypto_params=crypto_session.generate_crypto_params(),
            )]))
            res = self.terminal.transmit(apdu.RequestAPDU(
                instruction_class=0x90, instruction=0x53, p1=0x00, p2=0x00,
                data=ngr, expected_response_length=256
            ))
            if res.sw1 == 0x95 and res.sw2 == 0x00:
                return SmartTapResult(
                    result=SmartTapResultType.UnknownCollector,
                    values=[]
                )
            if not res.is_success():
                raise VASException("Failed to negotiate secure channel")

            nrs = list(ndef.message_decoder(res.data))
            if len(nrs) != 1:
                raise VASException("Invalid secure channel response")
            nrs = nrs[0]
            if not isinstance(nrs, data.NegotiateSecureChannelResponse):
                raise VASException("Invalid secure channel response")
            self.session.validate_response(nrs.session)

            srq = b"".join(ndef.message_encoder([data.ServiceRequest(
                version=1,
                session=self.session.next_request(),
                merchant=data.Merchant(
                    collector_id=self.terminal_config.collector_id,
                ),
                service_list=data.ServiceList(
                    object_types=[data.ObjectType.All],
                ),
                terminal_capabilities=data.POSCapabilities(
                    system_capabilities=data.SystemCapabilities(
                        zlib_supported=True,
                    ),
                    ui_capabilities=data.UICapabilities(),
                    checkout_capabilities=data.CheckoutCapabilities(),
                    cvm_capabilities=data.CVMCapabilities(),
                    vas_capabilities=data.GoogleVASCapabilities.PassOnly,
                )
            )]))
            res = self.terminal.transmit(apdu.RequestAPDU(
                instruction_class=0x90, instruction=0x50, p1=0x00, p2=0x00,
                data=srq, expected_response_length=256
            ))
            res_data = bytearray(res.data)
            while res.sw1 == 0x91 and res.sw2 == 0x00:
                res = self.terminal.transmit(apdu.RequestAPDU(
                    instruction_class=0x90, instruction=0xC0, p1=0x00, p2=0x00,
                    data=b"", expected_response_length=256
                ))
                res_data.extend(res.data)

            if res.sw1 == 0x90:
                ready_for_payment = True
                if res.sw2 == 0x00:
                    has_passes = True
                    pre_signed_auth = False
                elif res.sw2 == 0x01:
                    has_passes = False
                    pre_signed_auth = False
                elif res.sw2 == 0x02:
                    has_passes = True
                    pre_signed_auth = True
                else:
                    raise VASException(f"Failed to read data, unexpected response {res.sw1:02X} {res.sw2:02X}")
            elif res.sw1 == 0x91:
                ready_for_payment = False
                if res.sw2 == 0x01:
                    has_passes = True
                    pre_signed_auth = False
                elif res.sw2 == 0x02:
                    has_passes = False
                    pre_signed_auth = False
                else:
                    raise VASException(f"Failed to read data, unexpected response {res.sw1:02X} {res.sw2:02X}")
            elif res.sw1 == 0x93:
                if res.sw2 == 0x00:
                    return SmartTapResult(
                        result=SmartTapResultType.UnlockRequired,
                        values=[]
                    )
                elif res.sw2 == 0x01:
                    return SmartTapResult(
                        result=SmartTapResultType.Success,
                        ready_for_payment=False,
                        has_pases=False,
                        values=[]
                    )
                elif res.sw2 == 0x02:
                    return SmartTapResult(
                        result=SmartTapResultType.WaitingForSelection,
                        ready_for_payment=False,
                        has_pases=False,
                        values=[]
                    )
                else:
                    raise VASException(f"Failed to read data, unexpected response {res.sw1:02X} {res.sw2:02X}")
            else:
                raise VASException(f"Failed to read data, unexpected response {res.sw1:02X} {res.sw2:02X}")

            srs = list(ndef.message_decoder(res_data))
            if len(srs) != 1:
                raise VASException("Invalid get data response")
            srs = srs[0]
            self.session.validate_response(srs.session)

            decrypted_data = crypto_session.decrypt_data(
                nrs.handset_ephemeral_public_key, srs.response_bundle.encrypted_data
            )

            if srs.response_bundle.payload_status.compressed:
                decrypted_data = zlib.decompress(decrypted_data)

            return SmartTapResult(
                result=SmartTapResultType.Success,
                ready_for_payment=ready_for_payment,
                has_pases=has_passes,
                pre_signed_auth=pre_signed_auth,
                values=list(ndef.message_decoder(decrypted_data))
            )
        except ndef.record.DecodeError as e:
            raise VASException("Failed to decode payload") from e

    def push_data(
            self,
            service_status: typing.List[data.ServiceStatus] = None,
            new_service: typing.List[data.NewService] = None
    ):
        if service_status is None:
            service_status = []
        if new_service is None:
            new_service = []

        spr = b"".join(ndef.message_encoder([data.PushServiceRequest(
            version=1,
            session=self.session.next_request(),
            terminal_capabilities=data.POSCapabilities(
                system_capabilities=data.SystemCapabilities(
                    zlib_supported=True,
                ),
                ui_capabilities=data.UICapabilities(),
                checkout_capabilities=data.CheckoutCapabilities(),
                cvm_capabilities=data.CVMCapabilities(),
                vas_capabilities=data.GoogleVASCapabilities.PassOnly,
            ),
            service_status=service_status,
            new_service=new_service,
        )]))
        res = self.terminal.transmit(apdu.RequestAPDU(
            instruction_class=0x90, instruction=0x52, p1=0x00, p2=0x00,
            data=spr, expected_response_length=256
        ))
        if not res.is_success():
            raise VASException(f"Failed to push data, unexpected response {res.sw1:02X} {res.sw2:02X}")

        psr = list(ndef.message_decoder(res.data))
        if len(psr) != 1:
            raise VASException("Invalid push data response")
        psr = psr[0]
        if not isinstance(psr, data.PushServiceResponse):
            raise VASException("Invalid push data response")
        self.session.validate_response(psr.session)
