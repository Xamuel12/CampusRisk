from django.db import models
from django.contrib.auth.models import User
from django.core.validators import MaxValueValidator, MinValueValidator


class Asset(models.Model):
    owner = models.ForeignKey(User, on_delete=models.CASCADE, related_name="campus_assets", null=True, blank=True)
    asset_name = models.CharField(max_length=100)
    asset_description = models.TextField()
    department = models.CharField(max_length=100, blank=True)
    asset_value = models.PositiveSmallIntegerField(validators=[MinValueValidator(1), MaxValueValidator(5)])
    is_active = models.BooleanField(default=True)

    def __str__(self):
        return self.asset_name


class RiskScenario(models.Model):
    owner = models.ForeignKey(User, on_delete=models.CASCADE, related_name="risk_scenarios", null=True, blank=True)
    risk_name = models.CharField(max_length=100)
    risk_description = models.TextField()
    possible_effect = models.TextField()
    likelihood = models.PositiveSmallIntegerField(default=3, validators=[MinValueValidator(1), MaxValueValidator(5)])
    impact = models.PositiveSmallIntegerField(default=3, validators=[MinValueValidator(1), MaxValueValidator(5)])
    is_active = models.BooleanField(default=True)

    def __str__(self):
        return self.risk_name


class SecurityControl(models.Model):
    owner = models.ForeignKey(User, on_delete=models.CASCADE, related_name="security_controls", null=True, blank=True)
    control_name = models.CharField(max_length=100)
    control_description = models.TextField()
    affected_parameter = models.CharField(
        max_length=20,
        choices=[("likelihood", "Likelihood"), ("impact", "Impact")],
    )
    adjustment_rule = models.CharField(max_length=200)
    effectiveness_percent = models.PositiveSmallIntegerField(
        default=20,
        validators=[MinValueValidator(1), MaxValueValidator(100)],
    )
    scenarios = models.ManyToManyField(RiskScenario, blank=True, related_name="controls")
    is_active = models.BooleanField(default=True)

    def __str__(self):
        return self.control_name


class RiskParameter(models.Model):
    asset = models.ForeignKey(Asset, on_delete=models.CASCADE)
    risk = models.ForeignKey(RiskScenario, on_delete=models.CASCADE)
    likelihood = models.PositiveSmallIntegerField()
    impact = models.PositiveSmallIntegerField()
    asset_value = models.PositiveSmallIntegerField()
    risk_score = models.PositiveIntegerField()
    risk_level = models.CharField(max_length=20)


class SimulationResult(models.Model):
    TREATMENT_CHOICES = [
        ("mitigate", "Mitigate"),
        ("accept", "Accept"),
        ("transfer", "Transfer"),
        ("avoid", "Avoid"),
    ]
    STATUS_CHOICES = [
        ("open", "Open"),
        ("in_progress", "In progress"),
        ("completed", "Completed"),
        ("accepted", "Accepted"),
    ]
    owner = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name="risk_assessments")
    risk_owner = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name="owned_risks")
    risk = models.ForeignKey(RiskScenario, on_delete=models.CASCADE)
    asset = models.ForeignKey(Asset, on_delete=models.CASCADE)
    control = models.ForeignKey(SecurityControl, on_delete=models.SET_NULL, null=True, blank=True)
    initial_score = models.PositiveIntegerField()
    new_score = models.PositiveIntegerField()
    initial_level = models.CharField(max_length=20)
    new_level = models.CharField(max_length=20)
    initial_likelihood = models.PositiveSmallIntegerField(default=3, validators=[MinValueValidator(1), MaxValueValidator(5)])
    initial_impact = models.PositiveSmallIntegerField(default=3, validators=[MinValueValidator(1), MaxValueValidator(5)])
    residual_likelihood = models.PositiveSmallIntegerField(default=3, validators=[MinValueValidator(1), MaxValueValidator(5)])
    residual_impact = models.PositiveSmallIntegerField(default=3, validators=[MinValueValidator(1), MaxValueValidator(5)])
    low_risk_threshold_used = models.PositiveSmallIntegerField(default=5, validators=[MinValueValidator(1), MaxValueValidator(25)])
    moderate_risk_threshold_used = models.PositiveSmallIntegerField(default=12, validators=[MinValueValidator(1), MaxValueValidator(25)])
    confidence = models.PositiveSmallIntegerField(default=3, validators=[MinValueValidator(1), MaxValueValidator(5)])
    rationale = models.TextField(blank=True)
    treatment = models.CharField(max_length=12, choices=TREATMENT_CHOICES, default="mitigate")
    action_plan = models.TextField(blank=True)
    status = models.CharField(max_length=12, choices=STATUS_CHOICES, default="open")
    due_date = models.DateField(null=True, blank=True)
    review_date = models.DateField(null=True, blank=True)
    simulation_date = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-simulation_date']
        indexes = [models.Index(fields=["owner", "-simulation_date"])]


class RiskAuditEvent(models.Model):
    owner = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name="risk_audit_events")
    assessment = models.ForeignKey(SimulationResult, on_delete=models.SET_NULL, null=True, blank=True, related_name="audit_events")
    action = models.CharField(max_length=40)
    details = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]


class Profile(models.Model):
    ROLE_CHOICES = [
        ("manager", "Workspace manager"),
        ("analyst", "Risk analyst"),
    ]
    user = models.OneToOneField(User, on_delete=models.CASCADE, related_name="profile")
    phone = models.CharField(max_length=30, blank=True)
    department = models.CharField(max_length=100, blank=True)
    profile_picture = models.ImageField(upload_to="profiles/", blank=True, null=True)
    role = models.CharField(max_length=12, choices=ROLE_CHOICES, default="manager")
    low_risk_threshold = models.PositiveSmallIntegerField(
        default=5,
        validators=[MinValueValidator(1), MaxValueValidator(25)],
    )
    moderate_risk_threshold = models.PositiveSmallIntegerField(
        default=12,
        validators=[MinValueValidator(1), MaxValueValidator(25)],
    )

    def __str__(self):
        return f"{self.user.username} Profile"
