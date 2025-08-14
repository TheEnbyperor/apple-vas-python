import typing
import ber_tlv.tlv
import cryptography.hazmat.primitives.asymmetric.ec
import cryptography.hazmat.primitives.serialization
from . import google, apple, VASException


def parse_fci(data: bytes) -> typing.Union[apple.commands.AppleFCI, google.data.GoogleFCI]:
    try:
        data = ber_tlv.tlv.Tlv.parse(data)
    except Exception as e:
        raise ValueError("Failed to parse FCI") from e

    fci = next(filter(lambda t: t[0] == 0x6F, data), None)
    if not fci:
        raise ValueError("Not an FCI")
    fci = fci[1]

    implementation = next(filter(lambda t: t[0] == 0x50, fci), None)
    if not implementation:
        raise ValueError("Invalid FCI - implementation ID not present")
    implementation = implementation[1]

    if implementation == b"ApplePay":
        version = next(filter(lambda t: t[0] == 0x9F21, fci), None)
        caps = next(filter(lambda t: t[0] == 0x9F23, fci), None)
        nonce = next(filter(lambda t: t[0] == 0x9F24, fci), None)
        if not version:
            raise ValueError("Invalid FCI - version not present")
        if not caps:
            raise ValueError("Invalid FCI - capabilities not present")
        if not nonce:
            raise ValueError("Invalid FCI - nonce not present")

        if len(version[1]) != 2:
            raise ValueError("Invalid FCI - invalid version")

        return apple.commands.AppleFCI(
            version=(version[1][0], version[1][1]),
            nonce=nonce[1],
            capabilities=apple.commands.DeviceCapabilities(caps[1]),
        )

    elif implementation == b"AndroidPay":
        version = next(filter(lambda t: t[0] == 0xC0, fci), None)
        transaction_details = next(filter(lambda t: t[0] == 0xC1, fci), None)
        if not version:
            raise ValueError("Invalid FCI - version not present")
        if not transaction_details:
            raise ValueError("Invalid FCI - transaction details not present")
        if len(version[1]) != 2:
            raise ValueError("Invalid FCI - invalid version length")
        if len(transaction_details[1]) != 8:
            raise ValueError("Invalid FCI - transaction details length")

        transaction_mode = google.data.TransactionMode(transaction_details[1][0])
        encryption_details = google.data.EncryptionDetails(transaction_details[1][6])
        authentication_details = google.data.AuthenticationDetails(transaction_details[1][7])

        default_device_nonce = next(filter(lambda t: t[0] == 0xC2, fci), None)
        default_device_ephemeral_public_key = next(filter(lambda t: t[0] == 0xC3, fci), None)
        if default_device_nonce and len(default_device_nonce[1]) != 32:
            raise ValueError("Invalid FCI - invalid device nonce length")
        if default_device_ephemeral_public_key and len(default_device_ephemeral_public_key[1]) != 33:
            raise ValueError("Invalid FCI - invalid device ephemeral key length")
        default_device_ephemeral_public_key = cryptography.hazmat.primitives.asymmetric.ec.EllipticCurvePublicKey.from_encoded_point(
            cryptography.hazmat.primitives.asymmetric.ec.SECP256R1(), default_device_ephemeral_public_key[1]
        ) if default_device_ephemeral_public_key else None

        directory = []
        fci_proprietary = next(filter(lambda t: t[0] == 0xA5, fci), None)
        if fci_proprietary:
            ppse_data = next(filter(lambda t: t[0] == 0xBF0C, fci_proprietary[1]), None)
            if ppse_data:
                directory_entries = list(filter(lambda t: t[0] == 0x61, ppse_data[1]))
                for e in directory_entries:
                    aid = next(filter(lambda t: t[0] == 0x4F, e[1]), None)
                    priority = next(filter(lambda t: t[0] == 0x87, e[1]), None)
                    discretionary = next(filter(lambda t: t[0] == 0x73, e[1]), None)
                    if not aid:
                        raise ValueError("Invalid FCI - AID missing in directory entry")
                    if not priority:
                        raise ValueError("Invalid FCI - priority missing in directory entry")

                    application_entry = google.data.ApplicationDirectoryEntry(
                        aid=aid[1],
                        priority=int.from_bytes(priority[1], "big"),
                        device_nonce=default_device_nonce[1] if default_device_nonce else None,
                        device_ephemeral_key=default_device_ephemeral_public_key,
                    )

                    if discretionary:
                        min_version = next(filter(lambda t: t[0] == 0xDF6D, discretionary[1]), None)
                        max_version = next(filter(lambda t: t[0] == 0xDF4D, discretionary[1]), None)
                        device_nonce = next(filter(lambda t: t[0] == 0xDF6E, discretionary[1]), None)
                        device_ephemeral_public_key = next(filter(lambda t: t[0] == 0xDF6B, discretionary[1]), None)
                        capabilities = next(filter(lambda t: t[0] == 0xDF62, discretionary[1]), None)
                        if min_version:
                            if len(min_version[1]) != 2:
                                raise ValueError("Invalid FCI - invalid minimum version length")
                            application_entry.min_version = int.from_bytes(min_version[1])
                        if max_version:
                            if len(max_version[1]) != 2:
                                raise ValueError("Invalid FCI - invalid maximum version length")
                            application_entry.max_version = int.from_bytes(max_version[1])
                        if device_nonce:
                            if len(device_nonce[1]) != 32:
                                raise ValueError("Invalid FCI - invalid device nonce length")
                            application_entry.device_nonce = device_nonce[1]
                        if device_ephemeral_public_key:
                            if len(device_ephemeral_public_key[1]) != 33:
                                raise ValueError("Invalid FCI - invalid device ephemeral key length")
                            application_entry.device_ephemeral_key = cryptography.hazmat.primitives.asymmetric.ec.EllipticCurvePublicKey.from_encoded_point(
                                cryptography.hazmat.primitives.asymmetric.ec.SECP256R1(),
                                device_ephemeral_public_key[1]
                            )
                        if capabilities:
                            if len(capabilities[1]) != 1:
                                raise ValueError("Invalid FCI - invalid capabilities length")
                            application_entry.capabilities = google.data.ApplicationCapabilities(capabilities[1][0])

                    directory.append(application_entry)

        return google.data.GoogleFCI(
            version=int.from_bytes(version[1]),
            transaction_mode=transaction_mode,
            encryption_type=encryption_details.encryption_type,
            authentication_type=authentication_details.authentication_type,
            default_device_nonce=default_device_nonce[1] if default_device_nonce else None,
            default_device_ephemeral_key=default_device_ephemeral_public_key,
            directory=directory,
        )

    else:
        raise ValueError(f"Invalid FCI - unsupported implementation {implementation}")
