from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status

from app.config import Settings
from app.schemas import LoginRequest, SessionOut, UserOut
from app.security.deps import AuthDep, DbDep, SettingsDep, require_allowed_origin
from app.security.tokens import SESSION_COOKIE, csrf_token_for
from app.services import auth as auth_service

router = APIRouter(prefix="/auth", tags=["auth"])


def _set_session_cookie(response: Response, token: str, settings: Settings) -> None:
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=settings.session_absolute_hours * 3600,
        path="/api",
        httponly=True,
        secure=settings.session_cookie_secure,
        samesite="strict",
    )


@router.post(
    "/login",
    response_model=SessionOut,
    dependencies=[Depends(require_allowed_origin)],
    responses={401: {"description": "Invalid credentials"}, 429: {"description": "Rate limited"}},
)
def login(
    body: LoginRequest,
    request: Request,
    response: Response,
    db: DbDep,
    settings: SettingsDep,
) -> SessionOut:
    try:
        result = auth_service.login(
            db,
            settings,
            request.app.state.login_limiter,
            email=body.email,
            password=body.password,
            client_ip=request.client.host if request.client else "unknown",
            previous_token=request.cookies.get(SESSION_COOKIE),
        )
    except auth_service.RateLimitedError as exc:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "Too many login attempts. Try again later.",
            headers={"Retry-After": str(exc.retry_after)},
        ) from None
    except auth_service.InvalidCredentialsError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid email or password") from None

    _set_session_cookie(response, result.token, settings)
    return SessionOut(
        user=UserOut.model_validate(result.user),
        csrf_token=csrf_token_for(result.token, settings.secret_key.get_secret_value()),
        expires_at=result.session.expires_at,
    )


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(auth: AuthDep, db: DbDep, settings: SettingsDep) -> Response:
    auth_service.logout(db, auth.session)
    response = Response(status_code=status.HTTP_204_NO_CONTENT)
    response.delete_cookie(
        SESSION_COOKIE,
        path="/api",
        httponly=True,
        secure=settings.session_cookie_secure,
        samesite="strict",
    )
    return response


@router.get("/session", response_model=SessionOut)
def current_session(auth: AuthDep, settings: SettingsDep) -> SessionOut:
    return SessionOut(
        user=UserOut.model_validate(auth.user),
        csrf_token=csrf_token_for(auth.session_token, settings.secret_key.get_secret_value()),
        expires_at=auth.session.expires_at,
    )
