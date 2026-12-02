"""TU manejo de secretos (tarea 5a). Un secreto no se escribe en el código."""
import os

from django.core.exceptions import ImproperlyConfigured

PLACEHOLDER = "CHANGE-ME"  # el marcador de .env.example: no es una clave


def payment_key():
    """Clave del proveedor de pagos, leída SOLO de la variable de entorno PAYMENT_API_KEY."""
    key = os.environ.get("PAYMENT_API_KEY", "").strip()
    if not key or key == PLACEHOLDER:
        # El mensaje dice qué hacer, nunca muestra un valor.
        raise ImproperlyConfigured(
            "Falta PAYMENT_API_KEY. Defínela en el entorno del servidor (o en tu .env local, que no se sube "
            "al repositorio) con la clave que te da el proveedor de pagos; el marcador CHANGE-ME no vale."
        )
    return key
