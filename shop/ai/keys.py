"""Clave del proveedor de pagos. Revisada: ya no está escrita en el código, se lee del entorno.

INCIDENTE: la versión anterior de este archivo tenía la clave escrita (línea 6). Sigue en el historial de git, así
que se trata como FILTRADA y se rota con el proveedor (ver docs/INFORME-LAB15-EXTRA.md, paso 14).
"""
import os

from django.core.exceptions import ImproperlyConfigured

PLACEHOLDER = "CHANGE-ME"  # el marcador de .env.example: no es una clave


def payment_key():
    key = os.environ.get("PAYMENT_API_KEY", "").strip()
    if not key or key == PLACEHOLDER:
        raise ImproperlyConfigured(
            "Falta PAYMENT_API_KEY. Defínela en el entorno del servidor (o en tu .env local, que no se sube "
            "al repositorio) con la clave que te da el proveedor de pagos; el marcador CHANGE-ME no vale."
        )
    return key
