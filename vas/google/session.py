import secrets
from . import data
from .. import VASException

class SmartTapSession:
    def __init__(self):
        self.session_id = secrets.token_bytes(8)
        self.sequence = 0

    def next_request(self) -> data.Session:
        self.sequence += 1
        return data.Session(
            session_id=self.session_id,
            sequence=self.sequence,
            status=data.SmartTapStatus.Ok
        )

    def validate_response(self, response: data.Session):
        self.sequence += 1
        if response.session_id != self.session_id:
            raise VASException("Response from wrong session")
        if response.sequence != self.sequence:
            raise VASException("Response out of order")
        if response.status != data.SmartTapStatus.Ok:
            raise VASException(f"Unexpected response code: {response.status}")
