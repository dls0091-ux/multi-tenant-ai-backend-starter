"""HTTP-safe error type shared by every server module."""


class ApiError(Exception):
    """An error that maps directly to a JSON HTTP response."""

    def __init__(self, status: int, code: str, message: str, **details):
        super().__init__(message)
        self.status = int(status)
        self.code = code
        self.message = message
        self.details = details

    def to_dict(self) -> dict:
        body = {"code": self.code, "message": self.message}
        for key, value in self.details.items():
            if key not in body:
                body[key] = value
        return {"error": body}
