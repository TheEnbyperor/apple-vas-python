import time
import logging
import traceback
import nfc.clf.pn53x
import nfc.tag.tt4
import vas.apple.client
import vas.google.client
import vas.apple.crypto
import vas.config
import vas.apdu
import vas.client
from nfc.clf import RemoteTarget
from broadcast_frame_contactless_frontend import BroadcastFrameContactlessFrontend


pass_config_1 = vas.config.ApplePassConfig(
    pass_id="pass.com.passkit.pksamples.nfcdemo",
    merchant_url=None,
)
pass_config_1.key_store.load_key("""-----BEGIN EC PRIVATE KEY-----
MHcCAQEEID0VR/I814rQUqWIYPEhno+3kexN/jN2n1ub+mJ6ZWyhoAoGCCqGSM49
AwEHoUQDQgAEwKMBv29ByaSLiGF0FctuyB+Hs2oZ1kDIYhTVllPexNGudAlm8IWO
H0e+Exc97/zBdawu7Yl+XytQONszGzAK7w==
-----END EC PRIVATE KEY-----""")
pass_config_2 = vas.config.ApplePassConfig(
    pass_id="pass.com.pronto.zebra-wallet-pass.demo",
    merchant_url=None,
)
pass_config_2.key_store.load_key("""-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIPU2hwiTOSBVO3uf+xau7Zx31b/ZZirxSaa5+WW3PwzKoAoGCCqGSM49
AwEHoUQDQgAEOAuPfwpDM6fk8iqWsc6ow+s4eq/YNmMtYtzApmGczCi0KMW/hjjX
DpMoxrRhOR6y796o27/+k8F9FOLmlNyOTA==
-----END EC PRIVATE KEY-----""")
apple_terminal_config = vas.config.AppleTerminalConfig(
    mode=vas.config.AppleMode.FullVas,
    capabilities=vas.config.AppleTerminalCapabilities.VasOnly,
    passes=[pass_config_1, pass_config_2],
)
# with open("TEST_PRIVATE.key.pem", "r") as f:
#     google_terminal_config = vas.config.GoogleTerminalConfig.load_private_key(
#         # collector_id=12345678,
#         collector_id=20180608,
#         key_version=1,
#         key_pem=f.read(),
#     )

with open("google-priv.pem", "r") as f:
    google_terminal_config = vas.config.GoogleTerminalConfig.load_private_key(
        collector_id=17741247,
        key_version=1,
        key_pem=f.read(),
    )


class NFCTerminal(vas.apdu.Terminal):
    def __init__(self, device: nfc.tag.tt4.Type4Tag):
        self.device = device

    def transmit(self, request: vas.apdu.RequestAPDU) -> vas.apdu.ResponseAPDU:
        return vas.apdu.ResponseAPDU.decode(self.device.transceive(request.encode()))

def run_vas(tag):
    try:
        vas_client = vas.client.VASClient(
            NFCTerminal(tag),
            apple_config=apple_terminal_config,
            google_config=google_terminal_config,
        )
        try:
            client = vas_client.get_client()
            if isinstance(client, vas.apple.client.Client):
                print(list(client.do_exchange()))
            elif isinstance(client, vas.google.client.Client):
                resp = client.do_exchange()
                print(resp)
                if resp.result == vas.google.client.SmartTapResultType.Success:
                    service = next(filter(lambda o: (
                        o.issuer_id.issuer_type == vas.google.data.IssuerType.Merchant and
                        o.issuer_id.issuer_id == google_terminal_config.collector_id
                    ), resp.values), None)
                    objects = service.objects if service else []
                    client.push_data(service_status=[vas.google.data.ServiceStatus(
                        object_id=objects[0].object_id if objects else b"\x00",
                        usage=vas.google.data.ServiceUsage(
                            usage_type=vas.google.data.ServiceUsageType.Success,
                        ),
                    )])
        except vas.VASException:
            traceback.print_exc()
        tag.clf.device.chipset.command(0x52, b"\x00", 0.5)
    except (nfc.tag.tt4.Type4TagCommandError, nfc.clf.Error):
        pass
    return True

def main(path):
    clf = BroadcastFrameContactlessFrontend(path)
    print(f"Initialized device")
    tries = 0
    while True:
        target = clf.sense(
            RemoteTarget("106A"),
            RemoteTarget("106B"),
            broadcast=apple_terminal_config.capabilities.ecp.encode(),
        )
        if not target:
            tries = min(0, tries - 1)
            time.sleep(0.1)
            continue

        if tries > 0:
            time.sleep(0.5)
            continue

        NFCTerminal(clf.connect(rdwr={'on-connect': run_vas}))
        tries = 3
        time.sleep(1)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    main("usb")
