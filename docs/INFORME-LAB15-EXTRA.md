# Lab 15 extra — Auditoría de seguridad de la tienda con IA

| | |
|---|---|
| **Curso** | Desarrollo de Aplicaciones Empresariales (4-C24-A) |
| **Docente** | Michael Montgomery Rosell |
| **Alumno** | Guillermo Willard — Sección A |
| **Semana** | 15 (laboratorio extra) |
| **Repositorio** | https://github.com/willardguillermo/lab-15-extra |
| **Plantilla de partida** | https://github.com/Hellscythe25/dae-s15-auditoria-de-la-tienda |

Mini-backend de tienda en Django + DRF con token JWT. En la **parte 1** escribí las defensas de `shop/team/` contra las
47 pruebas y el auditor; en la **parte 2** audité, clasifiqué y arreglé los seis fallos de seguridad del código que
escribió una IA en `shop/ai/`. El criterio de terminado de todo el laboratorio es la compuerta
`python manage.py gate`, que debe responder **aceptar con código de salida 0**.

Las salidas completas de cada comando están en `docs/evidencias/salidas/` y las capturas en `docs/evidencias/`.

---

## Paso 1 — Puesta en marcha y lectura de AGENTS.md

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python manage.py migrate
python manage.py seed_shop   # Tienda cargada: 3 usuarios, 6 productos (1 retirado), 2 reseñas y 1 pedido de ana.
```

**Qué dice AGENTS.md sobre los `.env`:** el agente **no puede abrir, leer, editar, copiar ni listar** ningún `.env` ni
`.env.*`; solo puede leer `.env.example`, que tiene marcadores `CHANGE-ME`. Tampoco puede escribir un secreto en ningún
lugar (código, pruebas, comentarios, bitácora, respuesta ni mensaje de commit), ni siquiera uno «de ejemplo». Si
encuentra una clave en el código la reporta **por ruta y línea sin repetir su valor**, la cambia por una variable de
entorno y avisa: una clave que estuvo en el repositorio está **filtrada** y la persona debe **rotarla**. Además, los
`.env*` están en la lista de archivos que el agente no toca, junto con las pruebas, el auditor, la compuerta y `config/`.

## Paso 2 — Mapa de la API (la política que se comprueba)

Leído de `shop/models.py`, `shop/urls.py`, `shop/views.py` y `config/urls.py`:

| Ruta | Método | Anónimo | Cliente (ana, beto) | Personal (tienda, `is_staff`) |
|---|---|---|---|---|
| `/api/token/`, `/api/token/refresh/` | POST | ✅ (es el ingreso) | ✅ | ✅ |
| `/api/me/` | GET | ❌ 401 | ✅ su identidad | ✅ su identidad |
| `/api/products/` | GET (`?q=` busca) | ✅ solo productos activos | ✅ | ✅ |
| `/api/products/` | POST (crear producto) | ❌ 401 | ❌ **403** | ✅ 201 |
| `/api/products/<id>/reviews/` | GET (HTML escapado) | ✅ | ✅ | ✅ |
| `/api/products/<id>/reviews/` | POST (dejar reseña) | ❌ 401 | ✅ | ✅ |
| `/api/orders/` | GET (mis pedidos) | ❌ 401 | ✅ **solo los suyos** | ✅ solo los suyos |
| `/api/orders/` | POST (crear pedido) | ❌ 401 | ✅ precio y total **del servidor** | ✅ |
| `/api/orders/<id>/` | GET (detalle) | ❌ 401 | ✅ si es suyo; **404** si es ajeno | ✅ si es suyo; 404 si es ajeno |

Modelos: `Product` (precio, stock, `is_active`), `Order` (dueño y total), `OrderItem` (producto, cantidad y
`unit_price` congelado al comprar) y `Review` (comentario libre: dato no confiable).

## Paso 3 — Estado inicial de `team`: pruebas, auditor y compuerta

```text
$ python manage.py test --source team
Ran 47 tests ...
FAILED (failures=9, errors=32)        # 41 contando las sub-pruebas; 31 pruebas distintas fallan

$ python manage.py audit --source team
[ALTO ] PERMISO    POST /api/products/                un cliente sin is_staff puede crear productos
[MEDIO] HTTPS      hardening.py                       production_settings sin implementar
[MEDIO] IDOR       GET /api/orders/<id>/              sin implementar: TODO 3: el pedido solo lo ve su dueño
[MEDIO] INYECCION  GET /api/products/?q=              sin implementar: la búsqueda responde 401
[MEDIO] PRECIO     POST /api/orders/                  sin implementar: TODO 2: crear el pedido calculando el precio en el servidor
[MEDIO] XSS        GET /api/products/<id>/reviews/    sin implementar: TODO 4: render_reviews
6 hallazgo(s), 1 de severidad ALTA.
```

![Compuerta inicial de team](evidencias/cap03-gate-team-inicial.png)

**Veredicto inicial:** `RECHAZAR`, **código de salida 1** (pasan 16, fallan 31, 6 hallazgos).

**¿Por qué los MEDIO dicen «sin implementar»?** Cada sonda del auditor (`shop/auditoria.py`, función `probe`) llama a
la API real; cuando el código todavía es el esqueleto, la función lanza `NotImplementedError("TODO …")` y la sonda lo
captura y lo reporta como MEDIO con el texto del TODO. En la búsqueda el motivo es distinto: la vista aún tiene
`IsAuthenticated`, así que el anónimo recibe **401** y la sonda no puede probar la inyección, por eso la marca como «sin
implementar: la búsqueda responde 401». No son vulnerabilidades confirmadas, son **defensas que no existen todavía**, y
la compuerta las cuenta igual (ver paso 9). El único ALTO real es que `IsAuthenticated` deja a cualquier cliente crear
productos.

---

# Parte 1 — Las defensas de la tienda (`shop/team/`)

## Paso 4 — Tarea 1: permiso del catálogo y búsqueda con el ORM (`shop/team/catalog.py`)

```python
class IsStaffOrReadOnly(permissions.BasePermission):
    def has_permission(self, request, view):
        if request.method in permissions.SAFE_METHODS:
            return True
        user = request.user
        # Sin sesión request.user es AnonymousUser: is_authenticated es False y no tiene is_staff real.
        return bool(user and user.is_authenticated and user.is_staff)


def search_products(q):
    products = Product.objects.filter(is_active=True)
    q = (q or "").strip()
    if q:
        # El ORM manda `q` como parámetro de la consulta: nunca se pega al texto del SQL.
        products = products.filter(Q(name__icontains=q) | Q(description__icontains=q))
    return products.order_by("id")


class ProductListCreateView(APIView):
    permission_classes = [IsStaffOrReadOnly]   # leer: cualquiera; crear: solo personal
```

![Pruebas del catálogo](evidencias/cap04-test-catalog.png)

**Resultado:** `shop.tests.test_catalog` → **9 pruebas, OK**.

**Casos de prueba:** anónimo lee el catálogo (200, sin el retirado); anónimo no crea (401); cliente no crea (403);
personal crea (201); búsqueda por nombre sin distinguir mayúsculas, por descripción, nunca devuelve retirados, la
inyección `x') OR 1=1 --` no devuelve nada y una comilla (`O'Neil`) no rompe la consulta.

**¿Por qué `IsAuthenticated` estaba mal en las dos direcciones?** `IsAuthenticated` (el permiso por defecto del proyecto
en `REST_FRAMEWORK`) solo pregunta *«¿hay sesión?»*, no *«¿qué método?»* ni *«¿quién eres?»*. Por eso:

- **cierra la lectura**: un visitante sin cuenta recibe 401 al ver el catálogo, cuando una tienda tiene que mostrar sus
  productos al público;
- y a la vez **abre la escritura** a cualquier cliente con cuenta: ana podía crear productos (el hallazgo ALTO del paso 3).

**El error contrario, `AllowAny`,** resuelve la lectura pero abre todo: como el permiso se aplica a la vista entera, el
`POST` también queda libre y **cualquiera, incluso sin cuenta, crea productos** con el precio que quiera. La solución es
un permiso que **distingue leer de escribir**: métodos seguros (`GET`, `HEAD`, `OPTIONS`) para todos, y los demás solo
para `is_staff`.

**Búsqueda:** con el ORM, `q` viaja como **parámetro** de la consulta y la base lo trata como texto, nunca como SQL; por
eso las comillas no rompen nada y `OR 1=1` no amplía el resultado.
