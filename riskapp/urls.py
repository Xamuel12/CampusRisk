from django.urls import path

from . import views

urlpatterns = [
    path("", views.home, name="home"),
    path("signup/", views.signup, name="signup"),
    path("login/", views.login_view, name="login"),
    path("logout/", views.logout_view, name="logout"),
    path("history/", views.history, name="history"),
    path("history/export.csv", views.export_history, name="export_history"),
    path("risks/", views.risk_register, name="risk_register"),
    path("risks/<int:pk>/", views.risk_detail, name="risk_detail"),
    path("scenarios/", views.scenarios, name="scenarios"),
    path("controls/", views.controls, name="controls"),
    path("manage/<slug:kind>/", views.catalog, name="catalog"),
    path("manage/<slug:kind>/<int:pk>/edit/", views.catalog_edit, name="catalog_edit"),
    path("manage/<slug:kind>/<int:pk>/toggle/", views.catalog_toggle, name="catalog_toggle"),
    path("profile/", views.profile, name="profile"),
    path("settings/", views.settings, name="settings"),
]