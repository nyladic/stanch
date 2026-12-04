from django.urls import path
from django.contrib.auth.decorators import login_required
from . import views

urlpatterns = [
    path("about/", views.about),
    path("billing/", login_required(views.billing)),
]
