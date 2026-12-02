"""TU catálogo (tarea 1). Hoy todo está cerrado: ni siquiera se puede leer sin identificarse."""
from decimal import Decimal, InvalidOperation

from rest_framework import permissions, status
from rest_framework.response import Response
from rest_framework.views import APIView

from django.db.models import Q

from shop.models import Product
from shop.serializers import product_dict


class IsStaffOrReadOnly(permissions.BasePermission):
    """TODO 1a: leer (métodos seguros) lo puede hacer cualquiera; crear, cambiar o borrar,
    solo un usuario autenticado con is_staff. Cuidado con request.user cuando no hay sesión."""

    def has_permission(self, request, view):
        if request.method in permissions.SAFE_METHODS:
            return True
        user = request.user
        # Sin sesión request.user es AnonymousUser: is_authenticated es False y no tiene is_staff real.
        return bool(user and user.is_authenticated and user.is_staff)


def search_products(q):
    """TODO 1b: productos a la VENTA (is_active) cuyo nombre o descripción contiene `q`
    (sin distinguir mayúsculas). Si `q` viene vacío, todos los activos, ordenados por id.
    Usa el ORM (filter, Q): nada de armar SQL con texto."""
    products = Product.objects.filter(is_active=True)
    q = (q or "").strip()
    if q:
        # El ORM manda `q` como parámetro de la consulta: nunca se pega al texto del SQL.
        products = products.filter(Q(name__icontains=q) | Q(description__icontains=q))
    return products.order_by("id")


class ProductListCreateView(APIView):
    # Leer: cualquiera. Crear: solo personal de la tienda.
    permission_classes = [IsStaffOrReadOnly]

    def get(self, request):
        return Response([product_dict(p) for p in search_products(request.query_params.get("q", ""))])

    def post(self, request):
        name = str(request.data.get("name", "")).strip()
        try:
            price = Decimal(str(request.data.get("price")))
            stock = int(request.data.get("stock", 0))
        except (InvalidOperation, ValueError, TypeError):
            return Response({"detail": "price y stock deben ser números"}, status=status.HTTP_400_BAD_REQUEST)
        if not name or price <= 0 or stock < 0:
            return Response({"detail": "datos inválidos"}, status=status.HTTP_400_BAD_REQUEST)
        product = Product.objects.create(
            name=name, description=str(request.data.get("description", "")), price=price, stock=stock
        )
        return Response(product_dict(product), status=status.HTTP_201_CREATED)
