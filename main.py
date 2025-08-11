import time
import logging
import nfc.tag.tt4
import vas.crypto
import vas.config
import vas.apdu
import vas.client
from nfc.clf import RemoteTarget
from broadcast_frame_contactless_frontend import BroadcastFrameContactlessFrontend

class NFCTerminal(vas.apdu.Terminal):
    def __init__(self, device: nfc.tag.tt4.Type4Tag):
        self.device = device

    def transmit(self, request: vas.apdu.RequestAPDU) -> vas.apdu.ResponseAPDU:
        return vas.apdu.ResponseAPDU.decode(self.device.transceive(request.encode()))

def main(path):
    pass_config = vas.config.PassConfig(
        pass_id="pass.com.passkit.pksamples.nfcdemo",
        merchant_url=None,
    )
    pass_config.key_store.load_key("""-----BEGIN EC PRIVATE KEY-----
MHcCAQEEID0VR/I814rQUqWIYPEhno+3kexN/jN2n1ub+mJ6ZWyhoAoGCCqGSM49
AwEHoUQDQgAEwKMBv29ByaSLiGF0FctuyB+Hs2oZ1kDIYhTVllPexNGudAlm8IWO
H0e+Exc97/zBdawu7Yl+XytQONszGzAK7w==
-----END EC PRIVATE KEY-----""")
    terminal_config = vas.config.TerminalConfig(
        mode=vas.config.Mode.FullVas,
        capabilities=vas.config.TerminalCapabilities.VasOnly,
        passes=[pass_config],
    )

    clf = BroadcastFrameContactlessFrontend(path)
    print(f"Initialized device")
    while True:
        target = clf.sense(
            RemoteTarget("106A"),
            RemoteTarget("106B"),
            broadcast=terminal_config.capabilities.ecp.encode(),
        )
        if not target:
            continue

        tag = NFCTerminal(clf.connect(rdwr={'on-connect': lambda _: False}))

        vas_client = vas.client.VASClient(tag, terminal_config)
        vas_client.select_application()
        for res in vas_client.get_data():
            if res.result_type == vas.client.VASResultType.Success:
                print(res.vas_data.cryptogram.decrypt(res.pass_config))

        clf.device.chipset.in_communicate_thru(b"\xC2", 0.5)
        time.sleep(1)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    main("usb")
