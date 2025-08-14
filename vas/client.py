from . import VASException, fci, config, apdu, apple, google


class VASClient:
    def __init__(
            self, terminal: apdu.Terminal,
            apple_config: config.AppleTerminalConfig,
            google_config: config.GoogleTerminalConfig
    ):
        self.terminal = terminal
        self.apple_config = apple_config
        self.google_config = google_config

    def do_exchange(self):
        res = self.terminal.transmit(apdu.RequestAPDU(
            instruction_class=0x00, instruction=0xA4, p1=0x04, p2=0x00,
            data=b"OSE.VAS.01", expected_response_length=256
        ))
        if not res.is_success():
            raise VASException("Failed to select VAS application")
        try:
            fci_data = fci.parse_fci(res.data)
        except ValueError as e:
            raise VASException("Failed to parse select response") from e

        if isinstance(fci_data, apple.commands.AppleFCI):
            client = apple.client.Client(self.terminal, self.apple_config)
            return client.do_exchange(fci_data)
        elif isinstance(fci_data, google.data.GoogleFCI):
            client = google.client.Client(self.terminal, self.google_config)
            return client.do_exchange(fci_data)

