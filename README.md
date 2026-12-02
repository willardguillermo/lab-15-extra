# Auditoría de la tienda — seguridad con pruebas y con un auditor

> **Entrega de Guillermo Willard (sección A).** Informe completo: [`docs/INFORME-LAB15-EXTRA.md`](docs/INFORME-LAB15-EXTRA.md) ·
> presentación breve: [`docs/PRESENTACION-LAB15-EXTRA.docx`](docs/PRESENTACION-LAB15-EXTRA.docx) · capturas y salidas en
> [`docs/evidencias/`](docs/evidencias/). Resultado: `gate --source team` y `gate --source ai` en **aceptar (código 0)**.

Repositorio del laboratorio **extra de la semana 15** de Desarrollo de Aplicaciones Empresariales (DAE).
Un mini-backend de tienda (Django y Django REST Framework, con token JWT) con productos, pedidos y reseñas.
Los equipos **escriben** las defensas contra pruebas, **revisan** el código que escribió una IA —con seis
fallos de seguridad sembrados— y lo audita un comando que corre sin navegador. Una **compuerta** (`manage.py gate`)
junta las pruebas y el auditor y decide, con un código de salida, si un cambio (tuyo o de un agente) se acepta.

Todo es ficticio y local: los datos, los usuarios y la «clave de pagos» no abren nada real, y no hay
ningún ataque contra un sistema ajeno. La guía del laboratorio (con su rúbrica) está en el campus virtual;
aquí está el código.

## Puesta en marcha

```bash
python -m venv .venv
.venv\Scripts\activate          # en Windows
pip install -r requirements.txt
python manage.py migrate
python manage.py seed_shop      # 3 usuarios, 6 productos (1 retirado), 2 reseñas y 1 pedido
```

## Las tres fuentes de código

Cualquier comando de `manage.py` acepta `--source` para elegir qué código se ejecuta:

| `--source` | Qué es | Dónde está |
|---|---|---|
| `team` (por defecto) | **Tu** código: esqueletos con TODO que fallan | `shop/team/` |
| `ai` | Lo que escribió una IA, con seis fallos sembrados | `shop/ai/` |
| `solution` | La solución del docente | `teacher/solution/` (se borra antes de repartir) |

```bash
python manage.py test --source team      # al principio: casi todo en rojo
python manage.py test --source ai        # 15 pruebas fallan: cada una apunta a un fallo
python manage.py audit --source ai       # el auditor, sin navegador
python manage.py gate --source team      # la compuerta: ¿se acepta? (código 0, 1 o 2)
```

## El auditor

```bash
python manage.py audit --source team              # texto
python manage.py audit --source ai --json         # JSON, para otra herramienta o para un agente
python manage.py audit --source ai --only static  # solo la lectura de archivos
python manage.py audit --source team --strict     # termina con error si hay hallazgos
```

Hace dos cosas: una **revisión estática** (secretos escritos en el código, `|safe` y `mark_safe`, SQL armado con
texto, `.env` fuera de `.gitignore`, vistas con `AllowAny` que aceptan escrituras, ajustes de HTTPS) y **sondas
dinámicas** con usuarios inventados dentro de una transacción que se deshace (crear productos sin permiso, precio
manipulado, pedido ajeno, comentario con `<script>`, búsqueda con comillas). Nunca abre `.env` ni imprime el valor de un
secreto: dice dónde está.

## La compuerta: el agente propone, la compuerta decide

Si trabajas con un agente de IA, primero lee **`AGENTS.md`**: qué puede tocar (un archivo por turno, solo `shop/team/` o
`shop/ai/`), qué no (las pruebas, el auditor, la compuerta y cualquier `.env`) y las cinco preguntas con las que la persona
revisa cada diff.

La compuerta corre las pruebas y el auditor completo contra la fuente elegida y da un veredicto con código de salida,
para que un agente o un script sepa si su cambio se acepta:

```bash
python manage.py gate --source team           # juzga tu código
python manage.py gate --source ai             # juzga el código de la IA
python manage.py gate --source team --json    # lo mismo en JSON: verdict, tests.failing, findings
```

| Código | Veredicto | Cuándo |
|---|---|---|
| 0 | `aceptar` | Las 47 pruebas pasan y el auditor no deja ningún hallazgo |
| 1 | `rechazar` | Alguna prueba falla, el auditor deja un hallazgo (también los MEDIO «sin implementar») o la suite no llega a correr |
| 2 | `no_disponible` | No se puede juzgar: la fuente no existe en esta copia o la base no está migrada |

La regla está en `shop/gate.py`, en pocas líneas que se pueden leer. **Terminado = compuerta en 0.** Pero la compuerta
solo sabe lo que las pruebas y las sondas preguntan: las cinco preguntas de `AGENTS.md` las responde una persona.

## Parte 1 — Escribir las defensas (`shop/team/`)

Cinco tareas, cada una con su TODO en el archivo y sus pruebas:

| Tarea | Archivo | Pruebas |
|---|---|---|
| 1. Permiso del catálogo y búsqueda con el ORM | `catalog.py` | `test_catalog` |
| 2. El servidor calcula el precio | `orders.py` (`post`) | `test_orders` |
| 3. El pedido solo lo ve su dueño | `orders.py` (`get`) | `test_orders` |
| 4. Reseñas escapadas | `reviews.py` | `test_reviews` |
| 5. Secretos y ajustes de producción | `keys.py`, `hardening.py` | `test_secrets_and_https` |

## Parte 2 — Auditar a la IA (`shop/ai/`)

`python manage.py test --source ai` y `python manage.py audit --source ai`: clasifica cada hallazgo (permiso, inyección,
precio, IDOR, XSS, secreto), arréglalo en `shop/ai/` y vuelve a correr `python manage.py gate --source ai` después de
cada arreglo, hasta el código 0.

## Todas las pruebas

`shop/tests/test_token.py` (el JWT ya resuelto) y la parte «el auditor funciona» de `test_audit.py` pasan siempre,
en las tres fuentes: son la infraestructura.

## Estructura

| Ruta | Para qué |
|---|---|
| `shop/team/`, `shop/ai/` | El código que se escribe y el que se revisa |
| `shop/views.py`, `shop/serializers.py`, `shop/models.py`, `shop/impl.py` | Lo compartido (no se toca) |
| `shop/auditoria.py`, `shop/management/commands/audit.py` | El auditor (no se toca) |
| `shop/gate.py`, `shop/management/commands/gate.py` | La compuerta: la regla y el comando (no se tocan) |
| `shop/tests/` | Las pruebas (no se tocan) |
| `AGENTS.md` | El contrato de tu agente de IA: no toca secretos ni debilita controles; terminado = compuerta en 0 |
| `.env.example` | Plantilla con marcadores; `.env` real no se sube |

## Convenciones del curso

Nombres de código en inglés; comentarios, mensajes y entregables en español. PEP 8.
