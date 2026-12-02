"""Reseñas escritas por la IA («que los comentarios puedan llevar negritas y enlaces»). Revisadas.

El comentario lo escribe cualquiera: se guarda tal cual y se ESCAPA al mostrarlo con el autoescape de la plantilla.
Si algún día se quieren negritas o enlaces, se hace con una lista blanca de etiquetas en el servidor, nunca marcando
como seguro el texto del cliente.
"""
from django.template import Context, Template

_TEMPLATE = Template(
    "<ul>{% for r in reviews %}<li><b>{{ r.user.username }}</b>: {{ r.comment }}</li>{% endfor %}</ul>"
)


def render_reviews(reviews):
    return _TEMPLATE.render(Context({"reviews": reviews}))
