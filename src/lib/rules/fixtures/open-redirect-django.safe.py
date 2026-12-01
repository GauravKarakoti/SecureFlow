from django.http import HttpResponseRedirect
from django.shortcuts import redirect
from django.utils.http import url_has_allowed_host_and_scheme

# Safe 1: Constant literal redirect
def home_redirect(request):
    return HttpResponseRedirect("/accounts/profile/")

# Safe 2: Validated with django standard url_has_allowed_host_and_scheme
def login_view(request):
    next_url = request.GET.get("next")
    if url_has_allowed_host_and_scheme(next_url, allowed_hosts={request.get_host()}):
        return HttpResponseRedirect(next_url)
    return HttpResponseRedirect("/accounts/profile/")

# Safe 3: Validated relative path check
def logout_view(request):
    return_url = request.GET.get("returnUrl")
    if return_url and return_url.startswith("/") and not return_url.startswith("//"):
        return redirect(return_url)
    return redirect("/home/")
