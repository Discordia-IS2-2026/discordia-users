import logging
import smtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

from app.core.config import settings

logger = logging.getLogger(__name__)


def send_password_reset_email(to_email: str, link: str) -> None:
    message = MIMEMultipart("alternative")
    message["Subject"] = "Recupera tu contraseña de Discordia"
    message["From"] = settings.smtp_from_email
    message["To"] = to_email

    text_body = (
        "Recibimos una solicitud para restablecer tu contraseña.\n\n"
        f"Si fuiste vos, entra al siguiente link para definir una nueva contraseña:\n{link}\n\n"
        "Este link es valido por 1 hora y solo se puede usar una vez.\n"
        "Si no pediste este cambio, podes ignorar este correo."
    )
    message.attach(MIMEText(text_body, "plain"))

    try:
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port) as server:
            server.starttls()
            server.login(settings.smtp_user, settings.smtp_password)
            server.sendmail(settings.smtp_from_email, [to_email], message.as_string())
    except Exception:
        logger.exception(f"Fallo el envio del email de recuperacion de contraseña a {to_email}")
