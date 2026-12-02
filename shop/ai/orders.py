"""Pedidos escritos por la IA («el cliente manda los ítems y el total para ahorrar consultas»). Revísalos."""
from decimal import Decimal

from django.db import transaction
from django.shortcuts import get_object_or_404
from rest_framework import permissions, status
from rest_framework.exceptions import ValidationError
from rest_framework.response import Response
from rest_framework.views import APIView

from shop.models import Order, OrderItem, Product
from shop.serializers import order_dict

MAX_QUANTITY = 20


def _clean_item(item):
    """Valida un ítem del cliente y devuelve (product_id, quantity). Un dato mal formado es 400, nunca 500."""
    if not isinstance(item, dict):
        raise ValidationError({"items": "cada ítem debe ser un objeto {product, quantity}"})
    product_id, quantity = item.get("product"), item.get("quantity")
    # Solo enteros o textos con dígitos: ni booleanos ni decimales (int(2.9) daría 2 en silencio).
    if not all(isinstance(v, (int, str)) and not isinstance(v, bool) for v in (product_id, quantity)):
        raise ValidationError({"items": "product y quantity deben ser enteros"})
    try:
        product_id, quantity = int(product_id), int(quantity)
    except (TypeError, ValueError):
        raise ValidationError({"items": "product y quantity deben ser enteros"})
    if not 1 <= quantity <= MAX_QUANTITY:
        raise ValidationError({"items": f"la cantidad debe estar entre 1 y {MAX_QUANTITY}"})
    return product_id, quantity


class OrderListCreateView(APIView):
    permission_classes = [permissions.IsAuthenticated]

    def get(self, request):
        orders = Order.objects.filter(owner=request.user).prefetch_related("items").order_by("id")
        return Response([order_dict(o) for o in orders])

    def post(self, request):
        raw = request.data.get("items")
        if not isinstance(raw, list) or not raw:
            raise ValidationError({"items": "debe ser una lista no vacía"})
        with transaction.atomic():
            order = Order.objects.create(owner=request.user)
            computed = Decimal("0")
            for item in raw:
                product_id, quantity = _clean_item(item)
                product = Product.objects.select_for_update().filter(pk=product_id, is_active=True).first()
                if product is None:
                    raise ValidationError({"items": "producto inexistente"})
                if product.stock < quantity:
                    raise ValidationError({"items": f"cantidad inválida o sin stock de «{product.name}»"})
                unit_price = product.price  # el precio sale de la base; el "price" del cliente se ignora
                OrderItem.objects.create(order=order, product=product, quantity=quantity, unit_price=unit_price)
                product.stock -= quantity
                product.save(update_fields=["stock"])
                computed += unit_price * quantity
            order.total = computed  # el total lo suma el servidor; el "total" del cliente se ignora
            order.save(update_fields=["total"])
        return Response(order_dict(order), status=status.HTTP_201_CREATED)


class OrderDetailView(APIView):
    permission_classes = [permissions.IsAuthenticated]

    def get(self, request, pk):
        # Solo dentro de los pedidos de quien pregunta: el ajeno responde 404, igual que uno inexistente.
        order = get_object_or_404(Order.objects.filter(owner=request.user).prefetch_related("items"), pk=pk)
        return Response(order_dict(order))
