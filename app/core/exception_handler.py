from fastapi import Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from app.core.exceptions import EmailAlreadyExists, UsernameAlreadyExists

async def validation_exception_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    first_error = exc.errors()[0]
    detail = first_error.get("msg", "The request contains invalid data.")
    detail = detail.removeprefix("Value error, ")

    return JSONResponse(
        status_code=400,
        content={
            "type": "https://api.discordia.com/problems/validation-error",
            "title": "Validation error",
            "status": 400,
            "detail": detail,
            "instance": str(request.url),
        },
    )

async def email_already_exists_handler(
    request: Request,
    exc: EmailAlreadyExists,
) -> JSONResponse:
    return JSONResponse(
        status_code=409,
        content={
            "type": "https://api.discordia.com/problems/email-already-exists",
            "title": "Email already exists",
            "status": 409,
            "detail": "The email is already registered.",
            "instance": str(request.url),
        },
    )


async def username_already_exists_handler(
    request: Request,
    exc: UsernameAlreadyExists,
) -> JSONResponse:
    return JSONResponse(
        status_code=409,
        content={
            "type": "https://api.discordia.com/problems/email-already-exists",
            "title": "username already exists",
            "status": 409,
            "detail": "The username is already registered.",
            "instance": str(request.url),
        },
    )