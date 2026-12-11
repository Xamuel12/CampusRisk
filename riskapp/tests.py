import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from django.contrib.auth.models import User
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import TestCase, override_settings

from .models import Asset, Profile, RiskScenario, SecurityControl, SimulationResult
from .views import apply_control_effectiveness, calculate_risk_score, classify_risk


@override_settings(PASSWORD_HASHERS=["django.contrib.auth.hashers.MD5PasswordHasher"])
class RiskAssessmentTests(TestCase):
    def test_public_homepage_explains_project_and_links_to_signup(self):
        response = self.client.get("/")

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Turn risk awareness into better decisions.")
        self.assertContains(response, "Assess campus risks")
        self.assertContains(response, "Keep a useful risk register")
        self.assertContains(response, "/signup/")

    def test_signed_in_homepage_keeps_assessment_and_links_to_tools(self):
        user = User.objects.create_user(username="testuser", password="testpass123")
        self.client.force_login(user)

        response = self.client.get("/")

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Make campus risks easier to understand and act on.")
        self.assertContains(response, 'href="#assessment-form"')
        self.assertContains(response, 'href="/risks/"')
        self.assertContains(response, 'href="/scenarios/"')
        self.assertContains(response, 'href="/controls/"')

    def test_risk_score_formula(self):
        self.assertEqual(calculate_risk_score(4, 4), 16)

    def test_risk_classification_boundaries(self):
        self.assertEqual(classify_risk(5), "Low")
        self.assertEqual(classify_risk(6), "Moderate")
        self.assertEqual(classify_risk(12), "Moderate")
        self.assertEqual(classify_risk(13), "High")

    def test_control_effectiveness_rounds_to_rating_level_without_zeroing_risk(self):
        self.assertEqual(apply_control_effectiveness(4, 25), 3)
        self.assertEqual(apply_control_effectiveness(2, 25), 2)
        self.assertEqual(apply_control_effectiveness(1, 100), 1)

    def test_control_is_specific_to_applicable_risk(self):
        user = User.objects.create_user(username="testuser", password="testpass123")
        self.client.force_login(user)
        self.client.get("/")
        training = SecurityControl.objects.get(owner=user, control_name="User Training")
        phishing = RiskScenario.objects.get(owner=user, risk_name="Phishing")
        ransomware = RiskScenario.objects.get(owner=user, risk_name="Ransomware")
        backup = SecurityControl.objects.get(owner=user, control_name="Data Backup")

        self.assertTrue(training.scenarios.filter(pk=phishing.pk).exists())
        self.assertFalse(training.scenarios.filter(pk=ransomware.pk).exists())
        self.assertTrue(backup.scenarios.filter(pk=ransomware.pk).exists())

    def test_home_page_assessment(self):
        user = User.objects.create_user(username="testuser", password="testpass123")
        self.client.force_login(user)
        self.client.get("/")
        asset = Asset.objects.get(owner=user, asset_name="Student Records")
        risk = RiskScenario.objects.get(owner=user, risk_name="Phishing")
        control = SecurityControl.objects.get(owner=user, control_name="Two-Factor Authentication")
        response = self.client.post("/", {
            "asset": asset.pk,
            "risk": risk.pk,
            "control": control.pk,
            "likelihood": 4,
            "impact": 4,
            "confidence": 4,
            "rationale": "Staff awareness review.",
        })
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "16")
        self.assertContains(response, "12")
        assessment = SimulationResult.objects.get(owner=user)
        self.assertEqual(assessment.initial_score, 16)
        self.assertEqual(assessment.new_score, 12)
        self.assertEqual(assessment.residual_likelihood, 3)
        self.assertEqual(assessment.rationale, "Staff awareness review.")

    def test_controls_catalog_links_to_preselected_assessment(self):
        user = User.objects.create_user(username="testuser", password="testpass123")
        self.client.force_login(user)

        response = self.client.get("/controls/")
        control = SecurityControl.objects.get(owner=user, control_name="Two-Factor Authentication")
        self.assertContains(response, f"/?control={control.pk}")
        assessment = self.client.get("/", {"control": str(control.pk)})
        self.assertContains(assessment, f'<option value="{control.pk}" selected>')

    def test_profile_updates_user_and_profile_fields(self):
        user = User.objects.create_user(username="testuser", password="testpass123")
        self.client.force_login(user)

        response = self.client.post("/profile/", {
            "first_name": "Test",
            "last_name": "User",
            "email": "test@example.com",
            "phone": "555-0100",
            "department": "Campus Security",
        })

        self.assertRedirects(response, "/profile/")
        user.refresh_from_db()
        profile = Profile.objects.get(user=user)
        self.assertEqual(user.first_name, "Test")
        self.assertEqual(user.email, "test@example.com")
        self.assertEqual(profile.phone, "555-0100")
        self.assertEqual(profile.department, "Campus Security")

    def test_profile_rejects_duplicate_email(self):
        user = User.objects.create_user(username="testuser", password="testpass123", email="old@example.com")
        User.objects.create_user(username="another", password="testpass123", email="taken@example.com")
        self.client.force_login(user)

        response = self.client.post("/profile/", {
            "first_name": "Test",
            "last_name": "User",
            "email": "taken@example.com",
        })

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "already in use")
        user.refresh_from_db()
        self.assertEqual(user.email, "old@example.com")

    def test_signup_applies_configured_password_validation(self):
        response = self.client.post("/signup/", {
            "first_name": "New",
            "last_name": "Analyst",
            "username": "new-analyst",
            "email": "new-analyst@example.com",
            "password": "password123",
            "confirm_password": "password123",
        })

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "password")
        self.assertFalse(User.objects.filter(username="new-analyst").exists())

    def test_password_change_requires_current_password(self):
        user = User.objects.create_user(username="testuser", password="old-secret-111")
        self.client.force_login(user)

        response = self.client.post("/settings/", {
            "current_password": "incorrect",
            "new_password": "NewHardPassword!983",
            "confirm_password": "NewHardPassword!983",
        })

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "current password is incorrect")
        user.refresh_from_db()
        self.assertTrue(user.check_password("old-secret-111"))

    def test_password_change_updates_password_and_keeps_session(self):
        user = User.objects.create_user(username="testuser", password="old-secret-111")
        self.client.force_login(user)

        response = self.client.post("/settings/", {
            "current_password": "old-secret-111",
            "new_password": "NewHardPassword!983",
            "confirm_password": "NewHardPassword!983",
        })

        self.assertRedirects(response, "/settings/")
        user.refresh_from_db()
        self.assertTrue(user.check_password("NewHardPassword!983"))
        self.assertEqual(self.client.get("/settings/").status_code, 200)

    def test_workspace_thresholds_are_editable_and_change_risk_levels(self):
        user = User.objects.create_user(username="testuser", password="testpass123")
        self.client.force_login(user)

        response = self.client.post("/settings/", {
            "action": "thresholds",
            "low_risk_threshold": 3,
            "moderate_risk_threshold": 10,
        })

        self.assertRedirects(response, "/settings/")
        user.profile.refresh_from_db()
        self.assertEqual(user.profile.low_risk_threshold, 3)
        self.assertEqual(user.profile.moderate_risk_threshold, 10)

        self.client.get("/")
        asset = Asset.objects.get(owner=user, asset_name="Student Records")
        risk = RiskScenario.objects.get(owner=user, risk_name="Phishing")
        result = self.client.post("/", {
            "asset": asset.pk,
            "risk": risk.pk,
            "likelihood": 2,
            "impact": 2,
            "confidence": 3,
        })

        self.assertContains(result, "Moderate")
        assessment = SimulationResult.objects.get(owner=user)
        self.assertEqual(assessment.initial_level, "Moderate")
        self.assertEqual(assessment.low_risk_threshold_used, 3)
        self.assertEqual(assessment.moderate_risk_threshold_used, 10)

    def test_workspace_thresholds_require_increasing_cutoffs(self):
        user = User.objects.create_user(username="testuser", password="testpass123")
        self.client.force_login(user)

        response = self.client.post("/settings/", {
            "action": "thresholds",
            "low_risk_threshold": 12,
            "moderate_risk_threshold": 12,
        })

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.context["threshold_form"].errors)
        user.profile.refresh_from_db()
        self.assertEqual(user.profile.low_risk_threshold, 5)

    def test_assessment_history_is_private_to_each_user(self):
        user = User.objects.create_user(username="testuser", password="testpass123")
        other_user = User.objects.create_user(username="other", password="testpass123")
        self.client.force_login(user)
        self.client.get("/")
        owned_asset = Asset.objects.get(owner=user, asset_name="Student Records")
        owned_risk = RiskScenario.objects.get(owner=user, risk_name="Phishing")
        self.client.post("/", {
            "asset": owned_asset.pk,
            "risk": owned_risk.pk,
            "likelihood": 4,
            "impact": 4,
            "confidence": 3,
        })
        self.assertEqual(SimulationResult.objects.filter(owner=user).count(), 1)
        self.client.logout()
        self.client.force_login(other_user)

        response = self.client.get("/history/")

        self.assertContains(response, "No assessments match")
        self.assertEqual(response.context["results"].count(), 0)

    def test_assessment_rejects_another_users_catalog_item(self):
        user = User.objects.create_user(username="testuser", password="testpass123")
        other_user = User.objects.create_user(username="other", password="testpass123")
        self.client.force_login(user)
        self.client.get("/")
        foreign_asset = Asset.objects.create(
            owner=other_user,
            asset_name="Private asset",
            asset_description="Not available to this user",
            asset_value=3,
        )
        risk = RiskScenario.objects.get(owner=user, risk_name="Phishing")

        response = self.client.post("/", {
            "asset": foreign_asset.pk,
            "risk": risk.pk,
            "likelihood": 4,
            "impact": 4,
            "confidence": 3,
        })

        self.assertTrue(response.context["form"].errors)
        self.assertFalse(SimulationResult.objects.filter(owner=user).exists())
        self.assertContains(response, "Select a valid choice")

    def test_out_of_range_ratings_do_not_create_an_assessment(self):
        user = User.objects.create_user(username="testuser", password="testpass123")
        self.client.force_login(user)
        self.client.get("/")
        asset = Asset.objects.get(owner=user, asset_name="Student Records")
        risk = RiskScenario.objects.get(owner=user, risk_name="Phishing")

        response = self.client.post("/", {
            "asset": asset.pk,
            "risk": risk.pk,
            "likelihood": 8,
            "impact": 4,
            "confidence": 3,
        })

        self.assertFalse(SimulationResult.objects.filter(owner=user).exists())
        self.assertTrue(response.context["form"].errors)

    def test_catalog_can_create_edit_and_archive_owned_assets(self):
        user = User.objects.create_user(username="testuser", password="testpass123")
        self.client.force_login(user)

        response = self.client.post("/manage/assets/", {
            "asset_name": "Research Network",
            "asset_description": "Research compute services",
            "asset_value": 4,
        })

        asset = Asset.objects.get(owner=user, asset_name="Research Network")
        self.assertRedirects(response, "/manage/assets/")
        self.assertEqual(asset.asset_value, 4)
        self.assertEqual(self.client.post(f"/manage/assets/{asset.pk}/toggle/").status_code, 302)
        asset.refresh_from_db()
        self.assertFalse(asset.is_active)

    def test_analyst_cannot_manage_catalogs(self):
        user = User.objects.create_user(username="analyst", password="testpass123")
        Profile.objects.create(user=user, role="analyst")
        self.client.force_login(user)

        response = self.client.get("/manage/assets/")

        self.assertEqual(response.status_code, 403)

    def test_risk_detail_updates_treatment_and_audit_log(self):
        user = User.objects.create_user(username="testuser", password="testpass123")
        self.client.force_login(user)
        self.client.get("/")
        asset = Asset.objects.get(owner=user, asset_name="Student Records")
        risk = RiskScenario.objects.get(owner=user, risk_name="Phishing")
        self.client.post("/", {
            "asset": asset.pk,
            "risk": risk.pk,
            "likelihood": 4,
            "impact": 4,
            "confidence": 3,
        })
        assessment = SimulationResult.objects.get(owner=user)

        response = self.client.post(f"/risks/{assessment.pk}/", {
            "risk_owner": user.pk,
            "treatment": "mitigate",
            "action_plan": "Require MFA for privileged accounts.",
            "status": "in_progress",
            "due_date": "2027-01-15",
            "review_date": "2027-02-15",
        })

        self.assertRedirects(response, f"/risks/{assessment.pk}/")
        assessment.refresh_from_db()
        self.assertEqual(assessment.status, "in_progress")
        self.assertEqual(assessment.risk_owner, user)
        self.assertEqual(assessment.audit_events.count(), 2)

    def test_risk_detail_cannot_be_opened_by_another_user(self):
        owner = User.objects.create_user(username="owner", password="testpass123")
        other_user = User.objects.create_user(username="other", password="testpass123")
        self.client.force_login(owner)
        self.client.get("/")
        asset = Asset.objects.get(owner=owner, asset_name="Student Records")
        risk = RiskScenario.objects.get(owner=owner, risk_name="Phishing")
        self.client.post("/", {
            "asset": asset.pk,
            "risk": risk.pk,
            "likelihood": 4,
            "impact": 4,
            "confidence": 3,
        })
        assessment = SimulationResult.objects.get(owner=owner)
        self.client.force_login(other_user)

        response = self.client.get(f"/risks/{assessment.pk}/")

        self.assertEqual(response.status_code, 404)

    def test_csv_export_contains_only_signed_in_users_assessments(self):
        user = User.objects.create_user(username="testuser", password="testpass123")
        self.client.force_login(user)
        self.client.get("/")
        asset = Asset.objects.get(owner=user, asset_name="Student Records")
        risk = RiskScenario.objects.get(owner=user, risk_name="Phishing")
        self.client.post("/", {
            "asset": asset.pk,
            "risk": risk.pk,
            "likelihood": 4,
            "impact": 4,
            "confidence": 3,
            "rationale": '=HYPERLINK("https://example.test","open")',
        })

        response = self.client.get("/history/export.csv")

        self.assertEqual(response["Content-Type"], "text/csv")
        self.assertIn(b"Student Records", response.content)
        self.assertIn(b"Inherent score", response.content)
        self.assertIn(b"'=HYPERLINK", response.content)

    def test_invalid_export_date_is_rejected(self):
        user = User.objects.create_user(username="testuser", password="testpass123")
        self.client.force_login(user)

        response = self.client.get("/history/export.csv", {"date_from": "not-a-date"})

        self.assertEqual(response.status_code, 400)

    def test_history_can_filter_by_asset_department(self):
        user = User.objects.create_user(username="testuser", password="testpass123")
        self.client.force_login(user)
        self.client.get("/")
        asset = Asset.objects.get(owner=user, asset_name="Student Records")
        risk = RiskScenario.objects.get(owner=user, risk_name="Phishing")
        self.client.post("/", {
            "asset": asset.pk,
            "risk": risk.pk,
            "likelihood": 4,
            "impact": 4,
            "confidence": 3,
        })

        response = self.client.get("/history/", {"department": "Academic Affairs"})

        self.assertEqual(response.context["results"].count(), 1)
        self.assertEqual(response.context["filters"]["department"], "Academic Affairs")

    def test_backup_command_creates_consistent_non_overwriting_copy(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "live.sqlite3"
            destination = Path(directory) / "backup.sqlite3"
            with closing(sqlite3.connect(source)) as source_db:
                source_db.execute("CREATE TABLE sample (value TEXT)")
                source_db.execute("INSERT INTO sample VALUES ('saved')")
                source_db.commit()

            with patch("riskapp.management.commands.backup_risk_data.connection") as db_connection:
                db_connection.vendor = "sqlite"
                db_connection.settings_dict = {"NAME": source}
                call_command("backup_risk_data", output=str(destination))

            with closing(sqlite3.connect(destination)) as backup_db:
                self.assertEqual(backup_db.execute("PRAGMA integrity_check").fetchone()[0], "ok")
                self.assertEqual(backup_db.execute("SELECT value FROM sample").fetchone()[0], "saved")

            with patch("riskapp.management.commands.backup_risk_data.connection") as db_connection:
                db_connection.vendor = "sqlite"
                db_connection.settings_dict = {"NAME": source}
                with self.assertRaises(CommandError):
                    call_command("backup_risk_data", output=str(destination))
