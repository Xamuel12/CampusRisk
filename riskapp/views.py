import csv
from functools import wraps

from django.contrib import messages
from django.contrib.auth import login, logout, update_session_auth_hash
from django.contrib.auth.decorators import login_required
from django.contrib.auth.models import User
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import PermissionDenied, ValidationError
from django.core.validators import validate_email
from django.db import transaction
from django.db.models import Avg, Count, Q
from django.db.models.functions import TruncMonth
from django.http import Http404, HttpResponse, HttpResponseBadRequest
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.dateparse import parse_date
from django.utils import timezone
from django.views.decorators.http import require_POST

from .forms import (
    AssetForm,
    AssessmentActionForm,
    RiskAssessmentForm,
    RiskScenarioForm,
    RiskThresholdForm,
    SecurityControlForm,
)
from .models import (
    Asset,
    Profile,
    RiskAuditEvent,
    RiskScenario,
    SecurityControl,
    SimulationResult,
)


DEFAULT_ASSETS = [
    ("Student Records", "Academic and personal student records", 5, "Academic Affairs"),
    ("Learning Portal", "Online teaching and learning platform", 4, "Information Technology"),
    ("Staff Email", "Institutional staff communication system", 3, "Information Technology"),
]

DEFAULT_RISKS = [
    ("Phishing", "Deceptive messages seeking account access.", "Login details may be exposed or stolen.", 4, 4),
    ("Ransomware", "Malware that can encrypt or disrupt systems.", "Important information may become unavailable.", 3, 5),
    ("DDoS", "Traffic intended to disrupt service availability.", "The system may become slow or unavailable.", 3, 4),
    ("Insider Misuse", "Unauthorized or inappropriate use of internal access.", "Information may be changed or accessed without permission.", 2, 5),
    ("System Downtime", "Failure or interruption of a campus service.", "Students and staff may not be able to access the system.", 3, 4),
    ("Data Breach", "Unauthorized access to sensitive information.", "Private information may be exposed.", 3, 5),
]

DEFAULT_CONTROLS = [
    ("Two-Factor Authentication", "Additional verification for account access.", "likelihood", 25, "Reduces likelihood of unauthorized access.", ["Phishing", "Insider Misuse", "Data Breach"]),
    ("Patching", "Timely security updates for systems and software.", "likelihood", 25, "Reduces likelihood of known weaknesses being exploited.", ["Ransomware", "DDoS", "Data Breach"]),
    ("User Training", "Security awareness training for staff and students.", "likelihood", 25, "Reduces likelihood of successful social engineering.", ["Phishing", "Insider Misuse"]),
    ("Data Backup", "Protected, tested copies of important information.", "impact", 25, "Reduces the impact of data loss.", ["Ransomware", "Data Breach"]),
    ("System Recovery", "Documented recovery and continuity procedures.", "impact", 25, "Reduces the impact of service interruption.", ["System Downtime"]),
]

CATALOGS = {
    "assets": {
        "model": Asset,
        "form": AssetForm,
        "title": "Campus assets",
        "singular": "asset",
    },
    "scenarios": {
        "model": RiskScenario,
        "form": RiskScenarioForm,
        "title": "Risk scenarios",
        "singular": "scenario",
    },
    "controls": {
        "model": SecurityControl,
        "form": SecurityControlForm,
        "title": "Security controls",
        "singular": "control",
    },
}


def classify_risk(score, low_threshold=5, moderate_threshold=12):
    if score <= low_threshold:
        return "Low"
    if score <= moderate_threshold:
        return "Moderate"
    return "High"


def calculate_risk_score(likelihood, impact):
    return likelihood * impact


def apply_control_effectiveness(rating, effectiveness_percent):
    adjusted = (rating * (100 - effectiveness_percent) + 50) // 100
    return max(1, adjusted)


def get_profile(user):
    profile, _ = Profile.objects.get_or_create(user=user)
    return profile


def manager_required(view):
    @login_required
    @wraps(view)
    def wrapped(request, *args, **kwargs):
        if get_profile(request.user).role != "manager":
            raise PermissionDenied
        return view(request, *args, **kwargs)

    return wrapped


@transaction.atomic
def ensure_default_catalog(user):
    scenarios = {}
    for name, description, effect, likelihood, impact in DEFAULT_RISKS:
        scenario, _ = RiskScenario.objects.get_or_create(
            owner=user,
            risk_name=name,
            defaults={
                "risk_description": description,
                "possible_effect": effect,
                "likelihood": likelihood,
                "impact": impact,
            },
        )
        scenarios[name] = scenario

    for name, description, value, department in DEFAULT_ASSETS:
        Asset.objects.get_or_create(
            owner=user,
            asset_name=name,
            defaults={
                "asset_description": description,
                "department": department,
                "asset_value": value,
            },
        )

    for name, description, parameter, effectiveness, rule, applicable_names in DEFAULT_CONTROLS:
        control, created = SecurityControl.objects.get_or_create(
            owner=user,
            control_name=name,
            defaults={
                "control_description": description,
                "affected_parameter": parameter,
                "effectiveness_percent": effectiveness,
                "adjustment_rule": rule,
            },
        )
        if created:
            control.scenarios.set(scenarios[scenario_name] for scenario_name in applicable_names)


def get_catalog_config(kind):
    try:
        return CATALOGS[kind]
    except KeyError as error:
        raise Http404("Unknown catalog.") from error


def make_catalog_form(form_class, *, user, data=None, instance=None):
    if form_class is SecurityControlForm:
        return form_class(data=data, instance=instance, user=user)
    return form_class(data=data, instance=instance)


def filtered_assessments(user, params):
    results = SimulationResult.objects.filter(owner=user).select_related(
        "risk", "asset", "control", "risk_owner"
    )
    status = params.get("status", "")
    level = params.get("level", "")
    search = params.get("q", "").strip()
    department = params.get("department", "")
    raw_date_from = params.get("date_from", "")
    raw_date_to = params.get("date_to", "")
    date_from = parse_date(raw_date_from) if raw_date_from else None
    date_to = parse_date(raw_date_to) if raw_date_to else None
    date_error = bool((raw_date_from and not date_from) or (raw_date_to and not date_to))
    department_choices = set(
        Asset.objects.filter(owner=user)
        .exclude(department="")
        .values_list("department", flat=True)
        .distinct()
    )
    department_error = bool(department and department not in department_choices)
    if status in dict(SimulationResult.STATUS_CHOICES):
        results = results.filter(status=status)
    if level in {"Low", "Moderate", "High"}:
        results = results.filter(new_level=level)
    if search:
        results = results.filter(
            Q(risk__risk_name__icontains=search)
            | Q(asset__asset_name__icontains=search)
            | Q(action_plan__icontains=search)
            | Q(rationale__icontains=search)
            | Q(risk_owner__username__icontains=search)
        )
    if department and not department_error:
        results = results.filter(asset__department=department)
    elif department_error:
        results = results.none()
    if date_from and not date_error:
        results = results.filter(simulation_date__date__gte=date_from)
    if date_to and not date_error:
        results = results.filter(simulation_date__date__lte=date_to)
    return results, {
        "status": status,
        "level": level,
        "q": search,
        "date_from": raw_date_from if not date_error else "",
        "date_to": raw_date_to if not date_error else "",
        "date_error": date_error,
        "department": department if not department_error else "",
        "department_error": department_error,
    }


def safe_csv_cell(value):
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return f"'{value}"
    return value


def signup(request):
    if request.user.is_authenticated:
        return redirect("home")
    if request.method == "POST":
        first_name = request.POST.get("first_name", "").strip()
        last_name = request.POST.get("last_name", "").strip()
        username = request.POST.get("username", "").strip()
        email = request.POST.get("email", "").strip()
        password = request.POST.get("password", "")
        confirm_password = request.POST.get("confirm_password", "")

        if not all([first_name, last_name, username, email, password]):
            messages.error(request, "Please complete all required fields.")
        elif password != confirm_password:
            messages.error(request, "Passwords do not match.")
        elif len(password) < 8:
            messages.error(request, "Password must be at least 8 characters.")
        elif User.objects.filter(username=username).exists():
            messages.error(request, "That username is already in use.")
        elif User.objects.filter(email__iexact=email).exists():
            messages.error(request, "That email is already registered.")
        else:
            candidate = User(
                username=username,
                email=email,
                first_name=first_name,
                last_name=last_name,
            )
            try:
                validate_password(password, user=candidate)
            except ValidationError as error:
                for message in error.messages:
                    messages.error(request, message)
            else:
                user = User.objects.create_user(
                    username=username,
                    email=email,
                    password=password,
                    first_name=first_name,
                    last_name=last_name,
                )
                Profile.objects.create(user=user)
                login(request, user)
                messages.success(request, "Your account has been created.")
                return redirect("home")
    return render(request, "signup.html")


def login_view(request):
    if request.user.is_authenticated:
        return redirect("home")
    if request.method == "POST":
        from django.contrib.auth import authenticate

        username = request.POST.get("username", "").strip()
        password = request.POST.get("password", "")
        user = authenticate(request, username=username, password=password)
        if user:
            login(request, user)
            return redirect(request.GET.get("next") or "home")
        messages.error(request, "Invalid username or password.")
    return render(request, "login.html")


@login_required
def logout_view(request):
    logout(request)
    return redirect("login")


def home(request):
    if not request.user.is_authenticated:
        if request.method == "POST":
            return redirect("login")
        return render(request, "landing.html")

    ensure_default_catalog(request.user)
    profile = get_profile(request.user)
    result = None
    initial = {}
    if request.method == "GET":
        selected_control = request.GET.get("control", "")
        if selected_control.isdigit():
            initial["control"] = SecurityControl.objects.filter(
                owner=request.user,
                is_active=True,
                pk=int(selected_control),
            ).first()
    form = RiskAssessmentForm(
        request.POST if request.method == "POST" else None,
        user=request.user,
        initial=initial,
    )

    if request.method == "POST":
        if form.is_valid():
            asset = form.cleaned_data["asset"]
            risk = form.cleaned_data["risk"]
            control = form.cleaned_data["control"]
            initial_likelihood = form.cleaned_data["likelihood"]
            initial_impact = form.cleaned_data["impact"]
            confidence = form.cleaned_data["confidence"]
            rationale = form.cleaned_data["rationale"]
            initial_score = calculate_risk_score(initial_likelihood, initial_impact)
            residual_likelihood = initial_likelihood
            residual_impact = initial_impact
            control_applied = False
            control_applicable = False

            if control:
                control_applicable = (
                    not control.scenarios.exists()
                    or control.scenarios.filter(pk=risk.pk).exists()
                )
                if control_applicable:
                    starting_value = (
                        initial_likelihood
                        if control.affected_parameter == "likelihood"
                        else initial_impact
                    )
                    adjusted_value = apply_control_effectiveness(
                        starting_value,
                        control.effectiveness_percent,
                    )
                    control_applied = adjusted_value < starting_value
                    if control.affected_parameter == "likelihood":
                        residual_likelihood = adjusted_value
                    else:
                        residual_impact = adjusted_value

            new_score = calculate_risk_score(residual_likelihood, residual_impact)
            initial_level = classify_risk(
                initial_score,
                profile.low_risk_threshold,
                profile.moderate_risk_threshold,
            )
            new_level = classify_risk(
                new_score,
                profile.low_risk_threshold,
                profile.moderate_risk_threshold,
            )
            assessment = SimulationResult.objects.create(
                owner=request.user,
                risk_owner=request.user,
                risk=risk,
                asset=asset,
                control=control,
                initial_score=initial_score,
                new_score=new_score,
                initial_level=initial_level,
                new_level=new_level,
                initial_likelihood=initial_likelihood,
                initial_impact=initial_impact,
                residual_likelihood=residual_likelihood,
                residual_impact=residual_impact,
                low_risk_threshold_used=profile.low_risk_threshold,
                moderate_risk_threshold_used=profile.moderate_risk_threshold,
                confidence=confidence,
                rationale=rationale,
            )
            RiskAuditEvent.objects.create(
                owner=request.user,
                assessment=assessment,
                action="assessment_created",
                details=f"Assessment created for {risk.risk_name} on {asset.asset_name}.",
            )
            result = {
                "asset_name": asset.asset_name,
                "asset_value": asset.asset_value,
                "risk_name": risk.risk_name,
                "likelihood": initial_likelihood,
                "impact": initial_impact,
                "initial_score": initial_score,
                "initial_level": initial_level,
                "control_name": control.control_name if control else "No control selected",
                "control_applied": control_applied,
                "control_applicable": control_applicable,
                "new_likelihood": residual_likelihood,
                "new_impact": residual_impact,
                "new_score": new_score,
                "new_level": new_level,
                "reduction": initial_score - new_score,
                "effect": risk.possible_effect,
                "confidence": confidence,
                "assessment_id": assessment.pk,
            }
            messages.success(request, "Risk assessment saved to your register.")
        else:
            messages.error(request, "Check the assessment fields and correct the highlighted errors.")

    assessments = SimulationResult.objects.filter(owner=request.user)
    matrix_counts = {
        (row["initial_likelihood"], row["initial_impact"]): row["total"]
        for row in assessments.values("initial_likelihood", "initial_impact").annotate(total=Count("id"))
    }
    heatmap = [
        [
            {
                "likelihood": likelihood,
                "impact": impact,
                "count": matrix_counts.get((likelihood, impact), 0),
                "level": classify_risk(
                    likelihood * impact,
                    profile.low_risk_threshold,
                    profile.moderate_risk_threshold,
                ),
            }
            for impact in range(1, 6)
        ]
        for likelihood in range(5, 0, -1)
    ]
    trend = list(
        assessments.annotate(month=TruncMonth("simulation_date"))
        .values("month")
        .annotate(total=Count("id"), average_score=Avg("new_score"))
        .order_by("-month")[:6]
    )
    trend.reverse()
    max_monthly_count = max((item["total"] for item in trend), default=0)
    for item in trend:
        item["bar_width"] = round(item["total"] / max_monthly_count * 100) if max_monthly_count else 0
    context = {
        "form": form,
        "result": result,
        "profile": profile,
        "recent_results": assessments.select_related("risk", "asset", "risk_owner")[:5],
        "assessment_count": assessments.count(),
        "high_risk_count": assessments.filter(new_level="High").count(),
        "open_action_count": assessments.filter(status__in=["open", "in_progress"]).count(),
        "overdue_action_count": assessments.filter(
            status__in=["open", "in_progress"],
            due_date__lt=timezone.localdate(),
        ).count(),
        "heatmap": heatmap,
        "trend": trend,
    }
    return render(request, "home.html", context)


@login_required
def history(request):
    results, filters = filtered_assessments(request.user, request.GET)
    return render(
        request,
        "history.html",
        {
            "results": results,
            "filters": filters,
            "status_choices": SimulationResult.STATUS_CHOICES,
            "level_choices": ["Low", "Moderate", "High"],
            "department_choices": Asset.objects.filter(owner=request.user)
            .exclude(department="")
            .values_list("department", flat=True)
            .distinct()
            .order_by("department"),
            "profile": get_profile(request.user),
        },
    )


@login_required
def export_history(request):
    results, filters = filtered_assessments(request.user, request.GET)
    if filters["date_error"] or filters["department_error"]:
        return HttpResponseBadRequest("Invalid date or department filter.")
    response = HttpResponse(content_type="text/csv")
    response["Content-Disposition"] = 'attachment; filename="campus-risk-register.csv"'
    writer = csv.writer(response)
    writer.writerow(
        [
            "Date",
            "Asset",
            "Department",
            "Risk",
            "Inherent likelihood",
            "Inherent impact",
            "Inherent score",
            "Inherent level",
            "Low risk threshold",
            "Moderate risk threshold",
            "Residual likelihood",
            "Residual impact",
            "Residual score",
            "Residual level",
            "Control",
            "Risk owner",
            "Treatment",
            "Status",
            "Due date",
            "Review date",
            "Rationale",
            "Treatment actions",
        ]
    )
    for item in results:
        writer.writerow(
            safe_csv_cell(value)
            for value in [
                item.simulation_date.isoformat(),
                item.asset.asset_name,
                item.asset.department,
                item.risk.risk_name,
                item.initial_likelihood,
                item.initial_impact,
                item.initial_score,
                item.initial_level,
                item.low_risk_threshold_used,
                item.moderate_risk_threshold_used,
                item.residual_likelihood,
                item.residual_impact,
                item.new_score,
                item.new_level,
                item.control.control_name if item.control else "",
                item.risk_owner.get_full_name() or item.risk_owner.username if item.risk_owner else "",
                item.get_treatment_display(),
                item.get_status_display(),
                item.due_date or "",
                item.review_date or "",
                item.rationale,
                item.action_plan,
            ]
        )
    return response


@login_required
def risk_register(request):
    return history(request)


@login_required
def risk_detail(request, pk):
    assessment = get_object_or_404(
        SimulationResult.objects.select_related("risk", "asset", "control", "risk_owner"),
        pk=pk,
        owner=request.user,
    )
    profile = get_profile(request.user)
    can_edit = profile.role == "manager" or assessment.risk_owner_id == request.user.pk
    form = AssessmentActionForm(
        request.POST or None,
        instance=assessment,
        user=request.user,
    )
    if request.method == "POST" and not can_edit:
        raise PermissionDenied
    if request.method == "POST" and form.is_valid():
        form.save()
        RiskAuditEvent.objects.create(
            owner=request.user,
            assessment=assessment,
            action="treatment_updated",
            details=f"Treatment and review details updated for {assessment.risk.risk_name}.",
        )
        messages.success(request, "Risk treatment plan updated.")
        return redirect("risk_detail", pk=assessment.pk)
    return render(
        request,
        "risk_detail.html",
        {
            "assessment": assessment,
            "form": form,
            "audit_events": assessment.audit_events.all(),
            "profile": profile,
            "can_edit": can_edit,
        },
    )


@login_required
def scenarios(request):
    ensure_default_catalog(request.user)
    return render(
        request,
        "scenarios.html",
        {"risks": RiskScenario.objects.filter(owner=request.user, is_active=True), "profile": get_profile(request.user)},
    )


@login_required
def controls(request):
    ensure_default_catalog(request.user)
    control_list = SecurityControl.objects.filter(owner=request.user, is_active=True).prefetch_related("scenarios")
    return render(
        request,
        "controls.html",
        {"controls": control_list, "profile": get_profile(request.user)},
    )


@manager_required
def catalog(request, kind):
    ensure_default_catalog(request.user)
    config = get_catalog_config(kind)
    form_class = config["form"]
    form = make_catalog_form(
        form_class,
        user=request.user,
        data=request.POST if request.method == "POST" else None,
    )
    if request.method == "POST" and form.is_valid():
        item = form.save(commit=False)
        item.owner = request.user
        item.save()
        form.save_m2m()
        RiskAuditEvent.objects.create(
            owner=request.user,
            action=f"{kind}_created",
            details=f"Created {config['singular']}: {item}.",
        )
        messages.success(request, f"{config['singular'].capitalize()} created.")
        return redirect("catalog", kind=kind)
    items = config["model"].objects.filter(owner=request.user).order_by("is_active", "pk")
    return render(
        request,
        "catalog.html",
        {"config": config, "kind": kind, "form": form, "items": items, "profile": get_profile(request.user)},
    )


@manager_required
def catalog_edit(request, kind, pk):
    ensure_default_catalog(request.user)
    config = get_catalog_config(kind)
    item = get_object_or_404(config["model"], pk=pk, owner=request.user)
    form = make_catalog_form(
        config["form"],
        user=request.user,
        data=request.POST if request.method == "POST" else None,
        instance=item,
    )
    if request.method == "POST" and form.is_valid():
        item = form.save()
        RiskAuditEvent.objects.create(
            owner=request.user,
            action=f"{kind}_updated",
            details=f"Updated {config['singular']}: {item}.",
        )
        messages.success(request, f"{config['singular'].capitalize()} updated.")
        return redirect("catalog", kind=kind)
    return render(
        request,
        "catalog_form.html",
        {"config": config, "kind": kind, "form": form, "item": item, "profile": get_profile(request.user)},
    )


@manager_required
@require_POST
def catalog_toggle(request, kind, pk):
    config = get_catalog_config(kind)
    item = get_object_or_404(config["model"], pk=pk, owner=request.user)
    item.is_active = not item.is_active
    item.save(update_fields=["is_active"])
    action = "activated" if item.is_active else "archived"
    RiskAuditEvent.objects.create(
        owner=request.user,
        action=f"{kind}_{action}",
        details=f"{action.capitalize()} {config['singular']}: {item}.",
    )
    messages.success(request, f"{config['singular'].capitalize()} {action}.")
    return redirect("catalog", kind=kind)


@login_required
def profile(request):
    profile = get_profile(request.user)
    if request.method == "POST":
        email = request.POST.get("email", "").strip()
        if email:
            try:
                validate_email(email)
            except ValidationError:
                messages.error(request, "Enter a valid email address.")
                return render(request, "profile.html", {"profile": profile})
            if User.objects.filter(email__iexact=email).exclude(pk=request.user.pk).exists():
                messages.error(request, "That email address is already in use.")
                return render(request, "profile.html", {"profile": profile})

        request.user.first_name = request.POST.get("first_name", "").strip()
        request.user.last_name = request.POST.get("last_name", "").strip()
        request.user.email = email
        request.user.save()
        profile.phone = request.POST.get("phone", "").strip()
        profile.department = request.POST.get("department", "").strip()
        if "profile_picture" in request.FILES:
            profile.profile_picture = request.FILES["profile_picture"]
        profile.save()
        messages.success(request, "Profile updated successfully.")
        return redirect("profile")
    return render(request, "profile.html", {"profile": profile})


@login_required
def settings(request):
    profile = get_profile(request.user)
    threshold_form = RiskThresholdForm(instance=profile)
    if request.method == "POST":
        if request.POST.get("action") == "thresholds":
            threshold_form = RiskThresholdForm(request.POST, instance=profile)
            if threshold_form.is_valid():
                threshold_form.save()
                messages.success(request, "Risk scoring thresholds updated.")
                return redirect("settings")
        else:
            current_password = request.POST.get("current_password", "")
            new_password = request.POST.get("new_password", "")
            confirm_password = request.POST.get("confirm_password", "")
            if not current_password:
                messages.error(request, "Enter your current password.")
            elif not request.user.check_password(current_password):
                messages.error(request, "Your current password is incorrect.")
            elif not new_password:
                messages.error(request, "Enter a new password.")
            elif new_password != confirm_password:
                messages.error(request, "New passwords do not match.")
            else:
                try:
                    validate_password(new_password, user=request.user)
                except ValidationError as error:
                    for message in error.messages:
                        messages.error(request, message)
                else:
                    request.user.set_password(new_password)
                    request.user.save()
                    update_session_auth_hash(request, request.user)
                    messages.success(request, "Password changed successfully.")
                    return redirect("settings")
    return render(
        request,
        "settings.html",
        {"profile": profile, "threshold_form": threshold_form},
    )
