"""Error type carrying an HTTP status and an API error code."""


class ApiError(Exception):
    def __init__(self, status, code, message=""):
        super().__init__(message or code)
        self.status = status
        self.code = code
        self.message = message or code

    def payload(self):
        return {"error": {"code": self.code, "message": self.message}}


def invalid(message):
    return ApiError(422, "validation_failed", message)
