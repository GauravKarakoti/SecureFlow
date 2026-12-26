from django.http import JsonResponse
from .models import Account


def create_account(request):
    account = Account.objects.create(**request.data)
    return JsonResponse({"id": account.id})
