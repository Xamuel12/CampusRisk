from django import forms
from django.contrib.auth.models import User

from .models import Asset, Profile, RiskScenario, SecurityControl, SimulationResult


class RiskAssessmentForm(forms.Form):
    asset = forms.ModelChoiceField(queryset=Asset.objects.none(), label="Campus asset")
    risk = forms.ModelChoiceField(queryset=RiskScenario.objects.none(), label="Risk scenario")
    control = forms.ModelChoiceField(
        queryset=SecurityControl.objects.none(),
        required=False,
        empty_label="No control selected",
        label="Security control",
    )
    likelihood = forms.IntegerField(min_value=1, max_value=5, initial=3)
    impact = forms.IntegerField(min_value=1, max_value=5, initial=3)
    confidence = forms.IntegerField(min_value=1, max_value=5, initial=3)
    rationale = forms.CharField(required=False, widget=forms.Textarea(attrs={"rows": 3}))

    def __init__(self, *args, user, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["asset"].queryset = Asset.objects.filter(owner=user, is_active=True)
        self.fields["risk"].queryset = RiskScenario.objects.filter(owner=user, is_active=True)
        self.fields["control"].queryset = SecurityControl.objects.filter(owner=user, is_active=True)


class AssetForm(forms.ModelForm):
    class Meta:
        model = Asset
        fields = ["asset_name", "asset_description", "department", "asset_value"]
        labels = {"asset_value": "Criticality (1 = low, 5 = critical)"}
        widgets = {
            "asset_description": forms.Textarea(attrs={"rows": 3}),
            "asset_value": forms.NumberInput(attrs={"min": 1, "max": 5}),
        }


class RiskScenarioForm(forms.ModelForm):
    class Meta:
        model = RiskScenario
        fields = ["risk_name", "risk_description", "possible_effect", "likelihood", "impact"]
        widgets = {
            "risk_description": forms.Textarea(attrs={"rows": 3}),
            "possible_effect": forms.Textarea(attrs={"rows": 3}),
            "likelihood": forms.NumberInput(attrs={"min": 1, "max": 5}),
            "impact": forms.NumberInput(attrs={"min": 1, "max": 5}),
        }


class SecurityControlForm(forms.ModelForm):
    class Meta:
        model = SecurityControl
        fields = [
            "control_name",
            "control_description",
            "affected_parameter",
            "effectiveness_percent",
            "adjustment_rule",
            "scenarios",
        ]
        labels = {
            "effectiveness_percent": "Estimated effectiveness (%)",
            "scenarios": "Applicable risk scenarios (leave empty to apply to all)",
        }
        help_texts = {
            "effectiveness_percent": (
                "Applied proportionally to the selected rating, rounded to the nearest "
                "whole level, with a minimum rating of 1."
            ),
        }
        widgets = {
            "control_description": forms.Textarea(attrs={"rows": 3}),
            "effectiveness_percent": forms.NumberInput(attrs={"min": 1, "max": 100}),
            "scenarios": forms.CheckboxSelectMultiple(),
        }

    def __init__(self, *args, user, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["scenarios"].queryset = RiskScenario.objects.filter(owner=user, is_active=True)


class AssessmentActionForm(forms.ModelForm):
    class Meta:
        model = SimulationResult
        fields = ["risk_owner", "treatment", "action_plan", "status", "due_date", "review_date"]
        labels = {
            "risk_owner": "Risk owner",
            "action_plan": "Treatment actions",
        }
        widgets = {
            "action_plan": forms.Textarea(attrs={"rows": 4}),
            "due_date": forms.DateInput(attrs={"type": "date"}),
            "review_date": forms.DateInput(attrs={"type": "date"}),
        }

    def __init__(self, *args, user, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["risk_owner"].queryset = User.objects.filter(pk=user.pk, is_active=True)
        self.fields["risk_owner"].empty_label = "Unassigned"


class RiskThresholdForm(forms.ModelForm):
    class Meta:
        model = Profile
        fields = ["low_risk_threshold", "moderate_risk_threshold"]
        labels = {
            "low_risk_threshold": "Maximum Low score",
            "moderate_risk_threshold": "Maximum Moderate score",
        }
        widgets = {
            "low_risk_threshold": forms.NumberInput(attrs={"min": 1, "max": 25}),
            "moderate_risk_threshold": forms.NumberInput(attrs={"min": 1, "max": 25}),
        }
        help_texts = {
            "low_risk_threshold": "Scores up to this value are Low.",
            "moderate_risk_threshold": "Scores above Low and up to this value are Moderate; higher scores are High.",
        }

    def clean(self):
        cleaned_data = super().clean()
        low_threshold = cleaned_data.get("low_risk_threshold")
        moderate_threshold = cleaned_data.get("moderate_risk_threshold")
        if low_threshold is not None and moderate_threshold is not None and low_threshold >= moderate_threshold:
            self.add_error(
                "moderate_risk_threshold",
                "The Moderate threshold must be greater than the Low threshold.",
            )
        return cleaned_data
