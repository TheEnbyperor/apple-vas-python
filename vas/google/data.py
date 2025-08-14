import ndef
import enum
import typing
import dataclasses
import cryptography.hazmat.primitives.asymmetric.ec
import cryptography.hazmat.primitives.serialization
from .. import VASException


def un_bcd(data: bytes) -> int:
    v = 0
    for i in range(len(data)):
        v *= 100
        v += ((data[i] & 0xF0) >> 4) * 10 + (data[i] & 0x0F)
    return v


class AuthenticationType(enum.Enum):
    GenericKeyAuthentication = enum.auto()


class EncryptionType(enum.Enum):
    EccP256 = enum.auto()


class AuthenticationDetails:
    def __init__(self, value: int):
        self.value = value

    @property
    def authentication_type(self) -> AuthenticationType:
        if (self.value >> 4) == 0x08:
            return AuthenticationType.GenericKeyAuthentication
        else:
            raise VASException("Invalid authentication type")


class EncryptionDetails:
    def __init__(self, value: int):
        self.value = value

    @property
    def encryption_type(self) -> EncryptionType:
        if (self.value >> 4) == 0x08:
            return EncryptionType.EccP256
        else:
            raise VASException("Invalid encryption type")

class TransactionMode:
    def __init__(self, value: int):
        self.value = value

    @property
    def payment_enabled(self) -> bool:
        return bool(self.value & 0x80)

    @property
    def payment_requested(self) -> bool:
        return bool(self.value & 0x40)

    @property
    def pass_enabled(self) -> bool:
        return bool(self.value & 0x08)

    @property
    def pass_requested(self) -> bool:
        return bool(self.value & 0x04)

    def __repr__(self) -> str:
        return f"TransactionMode(payment_enabled={self.payment_enabled}, payment_requested={self.payment_requested}, pass_enabled={self.pass_enabled}, pass_requested={self.pass_requested})"


class ApplicationCapabilities:
    def __init__(self, value: int):
        self.value = value

    @property
    def vas_support(self) -> bool:
        return bool(self.value & 0x02)

    @property
    def skip_second_select(self) -> bool:
        return bool(self.value & 0x01)

    def __repr__(self) -> str:
        return f"ApplicationCapabilities(vas_support={self.vas_support}, skip_second_select={self.skip_second_select})"


@dataclasses.dataclass
class ApplicationDirectoryEntry:
    aid: bytes
    priority: int
    device_nonce: typing.Optional[bytes]
    device_ephemeral_key: cryptography.hazmat.primitives.asymmetric.ec.EllipticCurvePublicKey
    min_version: typing.Optional[int] = None
    max_version: typing.Optional[int] = None
    capabilities: typing.Optional[ApplicationCapabilities] = None


@dataclasses.dataclass
class GoogleFCI:
    version: int
    transaction_mode: TransactionMode
    encryption_type: EncryptionType
    authentication_type: AuthenticationType
    default_device_nonce: typing.Optional[bytes] = None
    default_device_ephemeral_key: typing.Optional[cryptography.hazmat.primitives.asymmetric.ec.EllipticCurvePublicKey] = None
    directory: typing.List[ApplicationDirectoryEntry] = dataclasses.field(default_factory=list)


class Text(ndef.text.TextRecord):
    @classmethod
    def _decode_payload(cls, octets, errors):
        flag = cls._decode_struct('B', octets)
        if flag & 0x3F >= len(octets):
            raise cls._decode_error("language code length exceeds payload")
        utf = "UTF-16" if flag >> 7 else "UTF-8"
        lang = octets[1:1+(flag & 0x3F)]
        try:
            text = octets[1+len(lang):].decode(utf)
        except UnicodeDecodeError:
            raise cls._decode_error("can't be decoded as {}".format(utf))
        return cls(text, lang or None, utf)


class SmartTapStatus(enum.Enum):
    Unknown = 0
    Ok = 1
    NdefFormatInvalid = 2
    UnsupportedVersion = 3
    InvalidSequenceNumber = 4
    UnknownMerchant = 5
    MerchantInfoMissing = 6
    ServiceDataMissing = 7
    ResendRequest = 8
    DataNotAvailableYet = 9


@dataclasses.dataclass
class Session(ndef.record.GlobalRecord):
    _type = 'urn:nfc:ext:ses'
    _decode_min_payload_length = 10
    _decode_max_payload_length = 10

    session_id: bytes
    sequence: int
    status: SmartTapStatus

    def _encode_payload(self):
        return bytes([
            *self.session_id[0:8],
            *self.sequence.to_bytes(1, "big"),
            self.status.value,
        ])

    @classmethod
    def _decode_payload(cls, octets, errors):
        return cls(
            session_id=octets[0:8],
            sequence=octets[8],
            status=SmartTapStatus(octets[9]),
        )


@dataclasses.dataclass
class CryptoParams(ndef.record.GlobalRecord):
    _type = 'urn:nfc:ext:cpr'

    reader_nonce: bytes
    auth_flag: int
    reader_ephemeral_public_key: cryptography.hazmat.primitives.asymmetric.ec.EllipticCurvePublicKey
    key_version: int
    collector_id: int
    reader_signature: bytes = dataclasses.field(default_factory=lambda: b"")

    def _encode_payload(self):
        return bytes([
            *self.reader_nonce[0:32],
            *self.auth_flag.to_bytes(1, "big"),
            *self.reader_ephemeral_public_key.public_bytes(
                cryptography.hazmat.primitives.serialization.Encoding.X962,
                cryptography.hazmat.primitives.serialization.PublicFormat.CompressedPoint
            ),
            *self.key_version.to_bytes(4, "big"),
            *b"".join(ndef.message_encoder([
                Signature(self.reader_signature),
                CollectorID(self.collector_id),
            ]))
        ])

    @classmethod
    def _decode_payload(cls, octets, errors):
        raise NotImplementedError()


@dataclasses.dataclass
class Signature(ndef.record.GlobalRecord):
    _type = 'urn:nfc:ext:sig'

    signature: bytes

    def _encode_payload(self):
        return bytes([
            0x04,
            *self.signature
        ])

    @classmethod
    def _decode_payload(cls, octets, errors):
        raise NotImplementedError()


@dataclasses.dataclass
class CollectorID(ndef.record.GlobalRecord):
    _type = 'urn:nfc:ext:cld'
    _decode_min_payload_length = 5
    _decode_max_payload_length = 5

    collector_id: int

    def _encode_payload(self):
        return bytes([
            0x04,
            *self.collector_id.to_bytes(4, "big")
        ])

    @classmethod
    def _decode_payload(cls, octets, errors):
        raise NotImplementedError()

class IssuerType(enum.Enum):
    Unspecified = 0
    Merchant = 1
    Wallet = 2
    Manufacturer = 3

@dataclasses.dataclass
class IssuerID(ndef.record.GlobalRecord):
    _type = 'urn:nfc:ext:i'
    _decode_min_payload_length = 2

    issuer_type: IssuerType
    issuer_id: int

    def _encode_payload(self):
        raise NotImplementedError()

    @classmethod
    def _decode_payload(cls, octets, errors):
        if octets[0] != 4:
            raise cls._decode_error("Invalid issuer ID format: {}", octets[0])
        return cls(
            issuer_type=IssuerType(octets[1]),
            issuer_id=int.from_bytes(octets[2:], "big"),
        )


@dataclasses.dataclass
class ObjectID(ndef.record.GlobalRecord):
    _type = 'urn:nfc:ext:oid'
    _decode_min_payload_length = 1

    object_id: bytes

    def _encode_payload(self):
        return bytes([
            0x04,
            *self.object_id
        ])

    @classmethod
    def _decode_payload(cls, octets, errors):
        if octets[0] != 4:
            raise cls._decode_error("Invalid object ID format: {}", octets[0])
        return cls(
            object_id=octets[1:]
        )


@dataclasses.dataclass
class CustomerID(ndef.record.GlobalRecord):
    _type = 'urn:nfc:ext:cid'
    _decode_min_payload_length = 1\

    customer_id: bytes

    def _encode_payload(self):
        raise NotImplementedError()

    @classmethod
    def _decode_payload(cls, octets, errors):
        if octets[0] != 4:
            raise cls._decode_error("Invalid customer ID format: {}", octets[0])
        return cls(
            customer_id=octets[1:]
        )


@dataclasses.dataclass
class UniqueTapID(ndef.record.GlobalRecord):
    _type = 'urn:nfc:ext:cut'
    _decode_min_payload_length = 1

    tap_id: bytes

    def _encode_payload(self):
        raise NotImplementedError()

    @classmethod
    def _decode_payload(cls, octets, errors):
        if octets[0] != 4:
            raise cls._decode_error("Invalid unique tap ID format: {}", octets[0])
        return cls(
            tap_id=octets[1:]
        )


@dataclasses.dataclass
class Merchant(ndef.record.GlobalRecord):
    _type = 'urn:nfc:ext:mer'

    collector_id: int

    def _encode_payload(self):
        return b"".join(ndef.message_encoder([
            CollectorID(self.collector_id),
        ]))

    @classmethod
    def _decode_payload(cls, octets, errors):
        raise NotImplementedError()


@dataclasses.dataclass
class HandsetEphemeralPublicKey(ndef.record.GlobalRecord):
    _type = 'urn:nfc:ext:dpk'
    _decode_min_payload_length = 33
    _decode_max_payload_length = 33

    public_key: cryptography.hazmat.primitives.asymmetric.ec.EllipticCurvePublicKey

    def _encode_payload(self):
        raise NotImplementedError()

    @classmethod
    def _decode_payload(cls, octets, errors):
        return cls(
            public_key=cryptography.hazmat.primitives.asymmetric.ec.EllipticCurvePublicKey.from_encoded_point(
                cryptography.hazmat.primitives.asymmetric.ec.SECP256R1(),
                octets,
            )
        )

class ObjectType(enum.Enum):
    All = 0
    AllExceptPPSE = 1
    PPSE = 2
    Loyalty = 3
    Offer = 4
    GiftCard = 5
    PrivateLabelCard = 6
    EventTicket = 7
    Flight = 8
    Transit = 9
    CloudBasedWallet = 10
    MobileMarketingPlatform = 11
    Generic = 12
    WalletCustomer = 40

@dataclasses.dataclass
class ServiceListRequest(ndef.record.GlobalRecord):
    _type = 'urn:nfc:ext:str'

    object_types: typing.List[ObjectType]

    def _encode_payload(self):
        return bytes([int(o.value) for o in self.object_types])

    @classmethod
    def _decode_payload(cls, octets, errors):
        raise NotImplementedError()


@dataclasses.dataclass
class ServiceList(ndef.record.GlobalRecord):
    _type = 'urn:nfc:ext:slr'

    object_types: typing.List[ObjectType]

    def _encode_payload(self):
        return b"".join(ndef.message_encoder([
            ServiceListRequest(self.object_types),
        ]))

    @classmethod
    def _decode_payload(cls, octets, errors):
        raise NotImplementedError()


@dataclasses.dataclass
class SystemCapabilities:
    standalone: bool = False
    semi_integrated: bool = False
    unattended: bool = False
    online: bool = False
    offline: bool = False
    mmp: bool = False
    zlib_supported: bool = False

    def encode(self) -> int:
        out = 0
        if self.standalone:
            out |= 0x01
        if self.semi_integrated:
            out |= 0x02
        if self.unattended:
            out |= 0x04
        if self.online:
            out |= 0x08
        if self.offline:
            out |= 0x10
        if self.mmp:
            out |= 0x20
        if self.zlib_supported:
            out |= 0x40
        return out


@dataclasses.dataclass
class UICapabilities:
    printer: bool = False
    printer_graphics: bool = False
    display: bool = False
    images: bool = False
    audio: bool = False
    animation: bool = False
    video: bool = False

    def encode(self) -> int:
        out = 0
        if self.printer:
            out |= 0x01
        if self.printer_graphics:
            out |= 0x02
        if self.display:
            out |= 0x04
        if self.images:
            out |= 0x08
        if self.audio:
            out |= 0x10
        if self.animation:
            out |= 0x20
        if self.video:
            out |= 0x40
        return out


@dataclasses.dataclass
class CheckoutCapabilities:
    payment: bool = False
    digital_receipts: bool = False
    service_issuance: bool = False
    ota_pos_data: bool = False

    def encode(self) -> int:
        out = 0
        if self.payment:
            out |= 0x01
        if self.digital_receipts:
            out |= 0x02
        if self.service_issuance:
            out |= 0x04
        if self.ota_pos_data:
            out |= 0x08
        return out


@dataclasses.dataclass
class CVMCapabilities:
    online_pin: bool = False
    cd_pin: bool = False
    signature: bool = False
    no_cvm: bool = False
    device_generated_code: bool = False
    sp_generated_code: bool = False
    id_capture: bool = False
    biometric: bool = False

    def encode(self) -> int:
        out = 0
        if self.online_pin:
            out |= 0x01
        if self.cd_pin:
            out |= 0x02
        if self.signature:
            out |= 0x04
        if self.no_cvm:
            out |= 0x08
        if self.device_generated_code:
            out |= 0x10
        if self.sp_generated_code:
            out |= 0x20
        if self.id_capture:
            out |= 0x40
        if self.biometric:
            out |= 0x80
        return out


@dataclasses.dataclass
class GoogleVASCapabilities(enum.Enum):
    PassOnly = 0x01
    PaymentOnly = 0x02
    PassAndPayment = 0x04
    PassOverPayment = 0x08


@dataclasses.dataclass
class POSCapabilities(ndef.record.GlobalRecord):
    _type = 'urn:nfc:ext:pcr'

    system_capabilities: SystemCapabilities
    ui_capabilities: UICapabilities
    checkout_capabilities: CheckoutCapabilities
    cvm_capabilities: CVMCapabilities
    vas_capabilities: GoogleVASCapabilities

    def _encode_payload(self):
        return bytes([
            self.system_capabilities.encode(),
            self.ui_capabilities.encode(),
            self.checkout_capabilities.encode(),
            self.cvm_capabilities.encode(),
            self.vas_capabilities.value
        ])

    @classmethod
    def _decode_payload(cls, octets, errors):
        raise NotImplementedError()

class PayloadStatus:
    def __init__(self, flag):
        self._flag = flag

    @property
    def encrypted(self):
        return bool(self._flag & 0x01)

    @property
    def compressed(self):
        return bool(self._flag & 0x02)

@dataclasses.dataclass
class ResponseBundle(ndef.record.GlobalRecord):
    _type = 'urn:nfc:ext:reb'
    _decode_min_payload_length = 2

    payload_status: PayloadStatus
    encrypted_data: bytes

    def _encode_payload(self):
        raise NotImplementedError()

    @classmethod
    def _decode_payload(cls, octets, errors):
        return cls(
            payload_status=PayloadStatus(octets[0]),
            encrypted_data=octets[1:],
        )


@dataclasses.dataclass
class Customer(ndef.record.GlobalRecord):
    _type = 'urn:nfc:ext:cus'

    customer_id: bytes
    customer_language: typing.Optional[str] = None
    unique_tap_id: typing.Optional[bytes] = None

    def _encode_payload(self):
        raise NotImplementedError()

    @classmethod
    def _decode_payload(cls, octets, errors):
        elms = list(ndef.message_decoder(octets))
        if len(elms) < 1:
            raise cls._decode_error("Invalid number of elements")
        customer_id = elms[0]
        i = 1
        if i < len(elms) and isinstance(elms[i], Text):
            customer_language = elms[i].text
            i += 1
        else:
            customer_language = None
        if i < len(elms) and isinstance(elms[i], UniqueTapID):
            unique_tap_id = elms[i].tap_id
            i += 1
        else:
            unique_tap_id = None
        if not isinstance(customer_id, CustomerID):
            raise cls._decode_error("Unexpected record type: {}", type(customer_id))
        return cls(
            customer_id=customer_id.customer_id,
            customer_language=customer_language,
            unique_tap_id=unique_tap_id,
        )

@dataclasses.dataclass
class BasePass(ndef.record.GlobalRecord):
    object_id: bytes
    redemption_data: typing.Union[str, bytes, int]

    def _encode_payload(self):
        raise NotImplementedError()

    @classmethod
    def _decode_payload(cls, octets, errors):
        elms = list(ndef.message_decoder(octets))
        if len(elms) != 2:
            raise cls._decode_error("Invalid number of elements")
        object_id = elms[0]
        redemption_data = elms[1]
        if not isinstance(object_id, ObjectID):
            raise cls._decode_error("Unexpected record type: {}", type(object_id))
        if isinstance(redemption_data, ndef.record.Record) and redemption_data.type == "urn:nfc:ext:n":
            if redemption_data.data[0] == 5:
                redemption_data = un_bcd(redemption_data.data[1:])
            elif redemption_data.data[0] == 4:
                redemption_data = redemption_data.data[1:]
            else:
                raise cls._decode_error("Unexpected redemption data format: {}", redemption_data.data[0])
        elif isinstance(redemption_data, Text):
            redemption_data = redemption_data.text
        else:
            raise cls._decode_error("Unexpected record type: {}", type(redemption_data))
        return cls(
            object_id=object_id.object_id,
            redemption_data=redemption_data
        )


@dataclasses.dataclass
class LoyaltyCard(BasePass):
    _type = 'urn:nfc:ext:ly'


@dataclasses.dataclass
class EventTicket(BasePass):
    _type = 'urn:nfc:ext:et'


@dataclasses.dataclass
class Offer(BasePass):
    _type = 'urn:nfc:ext:of'


@dataclasses.dataclass
class Flight(BasePass):
    _type = 'urn:nfc:ext:fl'


@dataclasses.dataclass
class Transit(BasePass):
    _type = 'urn:nfc:ext:tr'


@dataclasses.dataclass
class Generic(BasePass):
    _type = 'urn:nfc:ext:gr'


@dataclasses.dataclass
class GenericPrivate(BasePass):
    _type = 'urn:nfc:ext:gp'


@dataclasses.dataclass
class ServiceValue(ndef.record.GlobalRecord):
    _type = 'urn:nfc:ext:asv'

    issuer_id: IssuerID
    objects: typing.List[typing.Union[Customer, EventTicket, Offer, LoyaltyCard, Transit, Flight, Generic, GenericPrivate]]

    def _encode_payload(self):
        raise NotImplementedError()

    @classmethod
    def _decode_payload(cls, octets, errors):
        elms = list(ndef.message_decoder(octets))
        if len(elms) < 2:
            raise cls._decode_error("Invalid number of elements")
        issuer = elms[0]
        if not isinstance(issuer, IssuerID):
            raise cls._decode_error("Unexpected record type: {}", type(issuer))
        return cls(
            issuer_id=issuer,
            objects=elms[1:],
        )

class ServiceUsageType(enum.Enum):
    Unspecified = 0
    Success = 1
    InvalidFormat = 2
    InvalidValue = 3


class ServiceUsageTitle(Text):
    _name = 'sut'


class ServiceUsageDescription(ndef.UriRecord):
    _name = 'sud'


@dataclasses.dataclass
class ServiceUsage(ndef.record.GlobalRecord):
    _type = 'urn:nfc:ext:sug'

    usage_type: ServiceUsageType
    title: typing.Optional[str] = None
    description: typing.Optional[str] = None

    def _encode_payload(self):
        return bytes([
            self.usage_type.value,
            *(b"".join(ndef.message_encoder([
                *([ServiceUsageTitle(self.title)] if self.title else []),
                *([ServiceUsageDescription(self.description)] if self.description else []),
            ])) if self.title or self.description else b"")
        ])

    @classmethod
    def _decode_payload(cls, octets, errors):
        raise NotImplementedError()


class ServiceUpdateType(enum.Enum):
    NoOperation = 0
    RemoveServiceObject = 1
    SetBalance = 2
    AddBalance = 3
    SubjectBalance = 4
    Free = 5


@dataclasses.dataclass
class ServiceUpdate(ndef.record.GlobalRecord):
    _type = 'urn:nfc:ext:sup'

    update_type: ServiceUpdateType

    def _encode_payload(self):
        return bytes([
            self.update_type.value,
        ])

    @classmethod
    def _decode_payload(cls, octets, errors):
        raise NotImplementedError()


@dataclasses.dataclass
class ServiceStatus(ndef.record.GlobalRecord):
    _type = 'urn:nfc:ext:ssr'

    object_id: bytes
    usage: typing.Optional[ServiceUsage] = None
    update: typing.Optional[ServiceUpdate] = None

    def _encode_payload(self):
        return bytes([
            *b"".join(ndef.message_encoder([
                ObjectID(self.object_id),
                *([self.usage] if self.usage else []),
                *([self.update] if self.update else []),
            ]))
        ])

    @classmethod
    def _decode_payload(cls, octets, errors):
        raise NotImplementedError()


class NewServiceType(enum.Enum):
    Unspecified = 0
    Pass = 1
    Receipt = 2
    Survey = 3
    Goods = 4
    Signup = 5


class NewServiceTitle(Text):
    _name = 'nst'


class NewServiceUri(ndef.UriRecord):
    _name = 'nsu'


@dataclasses.dataclass
class NewService(ndef.record.GlobalRecord):
    _type = 'urn:nfc:ext:nsr'

    service_type: NewServiceType
    title: str
    url: str

    def _encode_payload(self):
        return bytes([
            self.service_type.value,
            *b"".join(ndef.message_encoder([
                NewServiceTitle(self.title),
                NewServiceUri(self.url),
            ]))
        ])

    @classmethod
    def _decode_payload(cls, octets, errors):
        raise NotImplementedError()


@dataclasses.dataclass
class NegotiateSecureChannelRequest(ndef.record.GlobalRecord):
    _type = 'urn:nfc:ext:ngr'

    version: int
    session: Session
    crypto_params: CryptoParams

    def _encode_payload(self):
        return bytes([
            *self.version.to_bytes(2, "big"),
            *b"".join(ndef.message_encoder([
                self.session,
                self.crypto_params,
            ]))
        ])

    @classmethod
    def _decode_payload(cls, octets, errors):
        raise NotImplementedError()


@dataclasses.dataclass
class NegotiateSecureChannelResponse(ndef.record.GlobalRecord):
    _type = 'urn:nfc:ext:nrs'

    session: Session
    handset_ephemeral_public_key: cryptography.hazmat.primitives.asymmetric.ec.EllipticCurvePublicKey

    def _encode_payload(self):
        raise NotImplementedError()

    @classmethod
    def _decode_payload(cls, octets, errors):
        elms = list(ndef.message_decoder(octets))
        if len(elms) != 2:
            raise cls._decode_error("Invalid number of elements")
        session = elms[0]
        handset_ephemeral_public_key = elms[1]
        if not isinstance(session, Session):
            raise cls._decode_error("Unexpected record type: {}", type(session))
        if not isinstance(handset_ephemeral_public_key, HandsetEphemeralPublicKey):
            raise cls._decode_error("Unexpected record type: {}", type(handset_ephemeral_public_key))
        return cls(
            session=session,
            handset_ephemeral_public_key=handset_ephemeral_public_key.public_key,
        )


@dataclasses.dataclass
class ServiceRequest(ndef.record.GlobalRecord):
    _type = 'urn:nfc:ext:srq'

    version: int
    session: Session
    merchant: Merchant
    service_list: ServiceList
    terminal_capabilities: POSCapabilities

    def _encode_payload(self):
        return bytes([
            *self.version.to_bytes(2, "big"),
            *b"".join(ndef.message_encoder([
                self.session,
                self.merchant,
                self.service_list,
                self.terminal_capabilities,
            ]))
        ])

    @classmethod
    def _decode_payload(cls, octets, errors):
        raise NotImplementedError()


@dataclasses.dataclass
class ServiceResponse(ndef.record.GlobalRecord):
    _type = 'urn:nfc:ext:srs'

    session: Session
    response_bundle: ResponseBundle

    def _encode_payload(self):
        raise NotImplementedError()

    @classmethod
    def _decode_payload(cls, octets, errors):
        elms = list(ndef.message_decoder(octets))
        if len(elms) != 2:
            raise cls._decode_error("Invalid number of elements")
        session = elms[0]
        resource_bundle = elms[1]
        if not isinstance(session, Session):
            raise cls._decode_error("Unexpected record type: {}", type(session))
        if not isinstance(resource_bundle, ResponseBundle):
            raise cls._decode_error("Unexpected record type: {}", type(resource_bundle))
        return cls(
            session=session,
            response_bundle=resource_bundle,
        )


@dataclasses.dataclass
class PushServiceRequest(ndef.record.GlobalRecord):
    _type = 'urn:nfc:ext:spr'

    version: int
    session: Session
    terminal_capabilities: POSCapabilities
    service_status: typing.List[ServiceStatus] = dataclasses.field(default_factory=list)
    new_service: typing.List[NewService] = dataclasses.field(default_factory=list)

    def _encode_payload(self):
        return bytes([
            *self.version.to_bytes(2, "big"),
            *b"".join(ndef.message_encoder([
                self.session,
                self.terminal_capabilities,
                *self.service_status,
                *self.new_service,
            ]))
        ])

    @classmethod
    def _decode_payload(cls, octets, errors):
        raise NotImplementedError()


@dataclasses.dataclass
class PushServiceResponse(ndef.record.GlobalRecord):
    _type = 'urn:nfc:ext:psr'

    session: Session

    def _encode_payload(self):
        raise NotImplementedError()

    @classmethod
    def _decode_payload(cls, octets, errors):
        elms = list(ndef.message_decoder(octets))
        if len(elms) != 1:
            raise cls._decode_error("Invalid number of elements")
        session = elms[0]
        if not isinstance(session, Session):
            raise cls._decode_error("Unexpected record type: {}", type(session))
        return cls(
            session=session,
        )


@dataclasses.dataclass
class MobileDeviceNonce(ndef.record.GlobalRecord):
    _type = 'urn:nfc:ext:mdn'
    _decode_min_payload_length = 33
    _decode_max_payload_length = 33

    nonce: bytes

    def _encode_payload(self):
        raise NotImplementedError()

    @classmethod
    def _decode_payload(cls, octets, errors):
        if octets[0] != 4:
            raise cls._decode_error("Invalid mobile device nonce format: {}", octets[0])
        return cls(
            nonce=octets[1:],
        )


ndef.Record.register_type(Text)
ndef.Record.register_type(Session)
ndef.Record.register_type(CryptoParams)
ndef.Record.register_type(Signature)
ndef.Record.register_type(CollectorID)
ndef.Record.register_type(IssuerID)
ndef.Record.register_type(CustomerID)
ndef.Record.register_type(UniqueTapID)
ndef.Record.register_type(ObjectID)
ndef.Record.register_type(Merchant)
ndef.Record.register_type(ServiceList)
ndef.Record.register_type(ServiceListRequest)
ndef.Record.register_type(POSCapabilities)
ndef.Record.register_type(HandsetEphemeralPublicKey)
ndef.Record.register_type(ResponseBundle)
ndef.Record.register_type(Customer)
ndef.Record.register_type(LoyaltyCard)
ndef.Record.register_type(EventTicket)
ndef.Record.register_type(Offer)
ndef.Record.register_type(Transit)
ndef.Record.register_type(Flight)
ndef.Record.register_type(Generic)
ndef.Record.register_type(GenericPrivate)
ndef.Record.register_type(ServiceValue)
ndef.Record.register_type(ServiceStatus)
ndef.Record.register_type(NewService)
ndef.Record.register_type(NegotiateSecureChannelRequest)
ndef.Record.register_type(NegotiateSecureChannelResponse)
ndef.Record.register_type(ServiceRequest)
ndef.Record.register_type(ServiceResponse)
ndef.Record.register_type(PushServiceRequest)
ndef.Record.register_type(PushServiceResponse)
ndef.Record.register_type(MobileDeviceNonce)
