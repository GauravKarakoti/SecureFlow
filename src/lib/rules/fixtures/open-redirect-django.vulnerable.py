from django.http import HttpResponseRedirect
from django.shortcuts import redirect

# Vulnerable 1: Direct request.GET.get passed to HttpResponseRedirect
def login_view(request):
    return HttpResponseRedirect(request.GET.get("next"))

# Vulnerable 2: Intermediate variable from request.GET without validation
def logout_view(request):
    return_url = request.GET.get("returnUrl")
    return HttpResponseRedirect(return_url)

# Vulnerable 3: Django shortcut redirect with request.GET
def account_switch(request):
    target = request.GET.get("redirect")
    return redirect(target)
