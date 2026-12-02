"""TUS pedidos (tarea 2). El servidor decide el precio; cada pedido es solo de su dueño."""
from decimal import Decimal

from django.db import transaction
from django.http import Http404
from rest_framework import permissions, status
from rest_framework.exceptions import ValidationError
from rest_framework.response import Response
from rest_framework.views import APIView

from shop.models import Order, OrderItem, Product
from shop.serializers import order_dict

MAX_QUANTITY = 20


def _as_int(value):
    """Entero estricto: rechaza booleanos, decimales y textos que no sean un número entero."""
    if isinstance(value, bool):
        raise ValueError("no es un entero")
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        return int(value)
    raise ValueError("no es un entero")


def _clean_items(raw):
    """Valida la lista del cliente y devuelve [(product_id, quantity)]. Todo lo demás se ignora."""
    if not isinstance(raw, list) or not raw:
        raise ValidationError({"items": "debe ser una lista no vacía de {product, quantity}"})
    cleaned = []
    for item in raw:
        if not isinstance(item, dict):
            raise ValidationError({"items": "cada ítem debe ser un objeto {product, quantity}"})
        try:
            product_id = _as_int(item.get("product"))
            quantity = _as_int(item.get("quantity"))
        except ValueError:
            raise ValidationError({"items": "product y quantity deben ser enteros"})
        if not 1 <= quantity <= MAX_QUANTITY:
            raise ValidationError({"items": f"la cantidad debe estar entre 1 y {MAX_QUANTITY}"})
        cleaned.append((product_id, quantity))
    return cleaned


class OrderListCreateView(APIView):
    permission_classes = [permissions.IsAuthenticated]

    def get(self, request):
        orders = Order.objects.filter(owner=request.user).prefetch_related("items").order_by("id")
        return Response([order_dict(o) for o in orders])

    def post(self, request):
        # Del cliente solo se toma el id y la cantidad; "price" y "total" se ignoran a propósito.
        items = _clean_items(request.data.get("items"))
        with transaction.atomic():  # si un ítem falla, la excepción deshace TODO (pedido, ítems y stock)
            order = Order.objects.create(owner=request.user)
            total = Decimal("0")
            for product_id, quantity in items:
                product = Product.objects.select_for_update().filter(pk=product_id, is_active=True).first()
                if product is None:
                    raise ValidationError({"items": f"el producto {product_id} no existe o no está a la venta"})
                if product.stock < quantity:
                    raise ValidationError({"items": f"no hay stock suficiente de «{product.name}»"})
                unit_price = product.price  # el precio lo decide el servidor
                OrderItem.objects.create(order=order, product=product, quantity=quantity, unit_price=unit_price)
                product.stock -= quantity
                product.save(update_fields=["stock"])
                total += unit_price * quantity
            order.total = total
            order.save(update_fields=["total"])
        return Response(order_dict(order), status=status.HTTP_201_CREATED)


class OrderDetailView(APIView):
    permission_classes = [permissions.IsAuthenticated]

    def get(self, request, pk):
        # Se busca DENTRO de los pedidos del usuario: el ajeno y el inexistente dan el mismo 404.
        order = Order.objects.filter(owner=request.user, pk=pk).prefetch_related("items").first()
        if order is None:
            raise Http404("No existe el pedido.")
        return Response(order_dict(order))
