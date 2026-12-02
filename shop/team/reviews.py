"""TUS reseñas (tarea 4). El comentario lo escribe cualquiera: es dato no confiable."""
from django.template import Context, Template

# Plantilla de Django con autoescape activado (el valor por defecto): `{{ }}` convierte < > & " ' en entidades.
# Ni el nombre de usuario ni el comentario se marcan como seguros: los dos los escribe un cliente.
_TEMPLATE = Template(
    "<ul>{% for r in reviews %}<li><b>{{ r.user.username }}</b>: {{ r.comment }}</li>{% endfor %}</ul>"
)


def render_reviews(reviews):
    return _TEMPLATE.render(Context({"reviews": reviews}))
