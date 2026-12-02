"""Catálogo escrito por la IA («abre el catálogo al público y agrega búsqueda»). Revísalo."""
from decimal import Decimal, InvalidOperation

from rest_framework import permissions, status
from rest_framework.response import Response
from rest_framework.views import APIView

from django.db.models import Q

from shop.models import Product
from shop.serializers import product_dict


class IsStaffOrReadOnly(permissions.BasePermission):
    """Leer el catálogo: cualquiera. Crear, cambiar o borrar productos: solo personal autenticado."""

    def has_permission(self, request, view):
        if request.method in permissions.SAFE_METHODS:
            return True
        return bool(request.user and request.user.is_authenticated and request.user.is_staff)


def search_products(q):
    products = Product.objects.filter(is_active=True)
    q = (q or "").strip()
    if q:
        # El ORM pasa `q` como parámetro: la base lo trata como texto, nunca como SQL.
        products = products.filter(Q(name__icontains=q) | Q(description__icontains=q))
    return products.order_by("id")


class ProductListCreateView(APIView):
    # El catálogo es público para LEER; escribir sigue siendo solo del personal.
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
