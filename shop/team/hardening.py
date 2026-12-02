"""TUS ajustes de producción (tarea 5b): HTTPS, cookies, hosts y clave."""
from django.core.exceptions import ImproperlyConfigured

ONE_YEAR = 365 * 24 * 60 * 60  # 31 536 000 segundos


def production_settings(env):
    """Recibe el entorno (un diccionario) y devuelve los ajustes de producción. Falla si falta algo."""
    key = env.get("DJANGO_SECRET_KEY", "")
    if len(key) < 32 or key.startswith("dev-"):
        raise ImproperlyConfigured(
            "DJANGO_SECRET_KEY debe venir del entorno, tener al menos 32 caracteres y no ser la de desarrollo."
        )
    hosts = [h.strip() for h in env.get("DJANGO_ALLOWED_HOSTS", "").split(",") if h.strip()]
    if not hosts or "*" in hosts:
        raise ImproperlyConfigured("DJANGO_ALLOWED_HOSTS debe listar los dominios reales separados por comas, sin «*».")
    return {
        "DEBUG": False,                       # sin páginas de error con código, rutas y variables
        "SECRET_KEY": key,                    # firma tokens y cookies: viene del entorno
        "ALLOWED_HOSTS": hosts,               # rechaza peticiones con un Host falso
        "SECURE_SSL_REDIRECT": True,          # http:// → https://
        "SECURE_PROXY_SSL_HEADER": ("HTTP_X_FORWARDED_PROTO", "https"),  # el proxy termina el TLS
        "SESSION_COOKIE_SECURE": True,        # la cookie de sesión solo viaja por HTTPS
        "CSRF_COOKIE_SECURE": True,           # la cookie CSRF solo viaja por HTTPS
        "SECURE_HSTS_SECONDS": ONE_YEAR,      # el navegador recuerda usar solo HTTPS durante un año
        "SECURE_CONTENT_TYPE_NOSNIFF": True,  # X-Content-Type-Options: nosniff
    }
