from django.http import JsonResponse
from rest_framework import serializers
from .models import Account


class AccountCreateSerializer(serializers.ModelSerializer):
    class Meta:
        model = Account
        fields = ["name", "email"]


def create_account(request):
    serializer = AccountCreateSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    account = Account.objects.create(**serializer.validated_data)
    return JsonResponse({"id": account.id})
