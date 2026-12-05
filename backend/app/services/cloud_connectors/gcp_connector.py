"""Google Cloud connector: Cloud Storage buckets, VPC firewall rules, Cloud SQL instances,
Compute Engine instances and the IAM bindings of one project.

Each collector records the settings the posture rules read. A setting that
could not be read is listed in ``config["_unreadable"]`` so the rules report
it as "not checked" instead of guessing. A resource type whose listing failed
is added to ``failed_types`` so the sync keeps what it already knows about it.
"""

from __future__ import annotations

import json
import logging
from typing import Callable

from app.services.cloud_connectors.base import (
    BaseCloudConnector, DiscoveredResource, demo_data_enabled, require_modules, sdk_missing,
)

logger = logging.getLogger(__name__)

PUBLIC_MEMBERS = {"allUsers", "allAuthenticatedUsers"}
# Instance metadata the posture rules read. Other keys can hold startup scripts
# and SSH keys, so only their names are stored.
READ_METADATA = ("block-project-ssh-keys", "enable-oslogin", "serial-port-enable")


class GCPConnector(BaseCloudConnector):
    PROVIDER = "gcp"
    SUPPORTED_RESOURCE_TYPES = [
        "google_storage_bucket",
        "google_compute_firewall",
        "google_sql_database_instance",
        "google_compute_instance",
        "google_project_iam_binding",
    ]

    def _get_credentials(self):
        require_modules("google.oauth2", "google.cloud.storage", "googleapiclient.discovery")
        from google.oauth2 import service_account
        sa_info = self.credentials.get("service_account_json", {})
        if isinstance(sa_info, str):
            sa_info = json.loads(sa_info)
        return service_account.Credentials.from_service_account_info(
            sa_info,
            scopes=["https://www.googleapis.com/auth/cloud-platform.read-only"],
        )

    @property
    def _project_id(self) -> str:
        return self.credentials.get("project_id", "")

    async def test_connection(self) -> dict:
        try:
            cred = self._get_credentials()
            from googleapiclient.discovery import build
            service = build("cloudresourcemanager", "v1", credentials=cred)
            project = service.projects().get(projectId=self._project_id).execute()
            return {"status": "connected", "details": {
                "project_id": project.get("projectId"),
                "project_name": project.get("name"),
            }}
        except ImportError:
            return {"status": "error", "error": str(sdk_missing("GCP"))}
        except Exception as e:
            return {"status": "error", "error": str(e)}

    async def discover(self, resource_types: list[str] | None = None) -> list[DiscoveredResource]:
        types_to_discover = self._filter_types(resource_types)

        try:
            cred = self._get_credentials()
        except ImportError:
            if demo_data_enabled():
                logger.warning("google SDK not installed — DEMO_DATA_ENABLED, returning sample resources")
                return self._simulated_resources()
            raise sdk_missing("GCP")
        except Exception as e:
            logger.error(f"GCP credential error: {e}")
            raise

        collectors: dict[str, Callable] = {
            "google_storage_bucket": self._discover_gcs_buckets,
            "google_compute_firewall": self._discover_firewall_rules,
            "google_sql_database_instance": self._discover_sql_instances,
            "google_compute_instance": self._discover_compute_instances,
            "google_project_iam_binding": self._discover_iam_bindings,
        }
        resources: list[DiscoveredResource] = []
        for rtype, collect in collectors.items():
            if rtype not in types_to_discover:
                continue
            try:
                resources.extend(collect(cred, self._project_id))
            except Exception as exc:  # noqa: BLE001 - one service failing must not stop the others
                self.failed_types.add(rtype)
                logger.warning("GCP %s discovery failed: %s", rtype, exc)

        logger.info(f"GCP discovery complete: {len(resources)} resources found")
        return resources

    # ── GCS Buckets ──────────────────────────────────────────────────────────

    def _discover_gcs_buckets(self, cred, project: str) -> list[DiscoveredResource]:
        from google.cloud import storage

        results = []
        for bucket in storage.Client(project=project, credentials=cred).list_buckets():
            iam = bucket.iam_configuration
            labels = dict(bucket.labels or {})
            config = {
                "name": bucket.name,
                "location": bucket.location,
                "storage_class": bucket.storage_class,
                "versioning_enabled": bool(bucket.versioning_enabled),
                "uniform_bucket_level_access": bool(iam.uniform_bucket_level_access_enabled),
                "public_access_prevention": iam.public_access_prevention,
                "default_encryption_key": bucket.default_kms_key_name,
                "logging_enabled": bool(bucket.get_logging()),
                "retention_policy": bool(bucket.retention_policy_effective_time),
                "labels": labels,
            }
            try:
                policy = bucket.get_iam_policy(requested_policy_version=3)
                config["public_members"] = sorted(
                    ({"role": b.get("role"), "member": member}
                     for b in policy.bindings for member in b.get("members", []) if member in PUBLIC_MEMBERS),
                    key=lambda grant: (str(grant["role"]), grant["member"]),
                )
            except Exception as exc:  # noqa: BLE001 - usually storage.buckets.getIamPolicy not granted
                config["_unreadable"] = ["public_members"]
                logger.warning("IAM policy of bucket %s could not be read: %s", bucket.name, exc)
            results.append(DiscoveredResource(
                provider="gcp", resource_type="google_storage_bucket",
                resource_id=f"projects/{project}/buckets/{bucket.name}",
                resource_name=bucket.name, region=bucket.location or "unknown", account_id=project,
                config=config, tags=labels,
            ))
        return results

    # ── Firewall Rules ───────────────────────────────────────────────────────

    def _discover_firewall_rules(self, cred, project: str) -> list[DiscoveredResource]:
        from googleapiclient.discovery import build

        compute = build("compute", "v1", credentials=cred)
        results = []
        req = compute.firewalls().list(project=project)
        while req is not None:
            resp = req.execute()
            for fw in resp.get("items", []):
                config = {
                    "name": fw["name"],
                    "network": fw.get("network", "").split("/")[-1],
                    "direction": fw.get("direction", "INGRESS"),
                    "priority": fw.get("priority"),
                    "source_ranges": fw.get("sourceRanges", []),
                    "allowed": [
                        {"protocol": a.get("IPProtocol"), "ports": a.get("ports", [])}
                        for a in fw.get("allowed", [])
                    ],
                    "target_tags": fw.get("targetTags", []),
                    "disabled": fw.get("disabled", False),
                }
                results.append(DiscoveredResource(
                    provider="gcp", resource_type="google_compute_firewall",
                    resource_id=fw.get("selfLink", f"projects/{project}/global/firewalls/{fw['name']}"),
                    resource_name=fw["name"], region="global", account_id=project,
                    config=config,
                ))
            req = compute.firewalls().list_next(previous_request=req, previous_response=resp)
        return results

    # ── Cloud SQL ────────────────────────────────────────────────────────────

    def _discover_sql_instances(self, cred, project: str) -> list[DiscoveredResource]:
        from googleapiclient.discovery import build

        sqladmin = build("sqladmin", "v1beta4", credentials=cred)
        results = []
        req = sqladmin.instances().list(project=project)
        while req is not None:
            resp = req.execute()
            for inst in resp.get("items", []):
                settings = inst.get("settings", {})
                ip_config = settings.get("ipConfiguration", {})
                backup_config = settings.get("backupConfiguration", {})
                config = {
                    "name": inst["name"],
                    "database_version": inst.get("databaseVersion"),
                    "region": inst.get("region"),
                    "tier": settings.get("tier"),
                    "availability_type": settings.get("availabilityType", "ZONAL"),
                    "ssl_mode": ip_config.get("sslMode"),
                    "require_ssl": ip_config.get("requireSsl", False),
                    "ipv4_enabled": ip_config.get("ipv4Enabled", False),
                    "authorized_networks": [
                        n.get("value") for n in ip_config.get("authorizedNetworks", [])
                    ],
                    "backup_enabled": backup_config.get("enabled", False),
                    "point_in_time_recovery_enabled": backup_config.get("pointInTimeRecoveryEnabled", False),
                    "deletion_protection": settings.get("deletionProtectionEnabled", False),
                    "maintenance_window": bool(settings.get("maintenanceWindow")),
                }
                results.append(DiscoveredResource(
                    provider="gcp", resource_type="google_sql_database_instance",
                    resource_id=f"projects/{project}/instances/{inst['name']}",
                    resource_name=inst["name"], region=inst.get("region", "unknown"), account_id=project,
                    config=config,
                ))
            req = sqladmin.instances().list_next(previous_request=req, previous_response=resp)
        return results

    # ── Compute Instances ────────────────────────────────────────────────────

    def _discover_compute_instances(self, cred, project: str) -> list[DiscoveredResource]:
        from googleapiclient.discovery import build

        compute = build("compute", "v1", credentials=cred)
        results = []
        req = compute.instances().aggregatedList(project=project)
        while req is not None:
            resp = req.execute()
            for zone_group in resp.get("items", {}).values():
                for inst in zone_group.get("instances", []):
                    zone = inst.get("zone", "").split("/")[-1]
                    shielded = inst.get("shieldedInstanceConfig", {})
                    metadata = {m.get("key"): m.get("value") for m in inst.get("metadata", {}).get("items", [])}
                    labels = inst.get("labels", {})
                    config = {
                        "name": inst["name"],
                        "machine_type": inst.get("machineType", "").split("/")[-1],
                        "zone": zone,
                        "status": inst.get("status"),
                        "has_external_ip": any(i.get("accessConfigs") for i in inst.get("networkInterfaces", [])),
                        "can_ip_forward": inst.get("canIpForward", False),
                        "deletion_protection": inst.get("deletionProtection", False),
                        "shielded": {
                            "secure_boot": bool(shielded.get("enableSecureBoot")),
                            "vtpm": bool(shielded.get("enableVtpm")),
                            "integrity_monitoring": bool(shielded.get("enableIntegrityMonitoring")),
                        },
                        "service_accounts": [
                            {"email": sa.get("email"), "scopes": sa.get("scopes", [])}
                            for sa in inst.get("serviceAccounts", [])
                        ],
                        "metadata": {key: metadata[key] for key in READ_METADATA if key in metadata},
                        "metadata_items": sorted(k for k in metadata if k),
                        "is_windows": any(
                            "windows" in licence.lower()
                            for disk in inst.get("disks", []) for licence in disk.get("licenses", [])
                        ),
                        "labels": labels,
                    }
                    results.append(DiscoveredResource(
                        provider="gcp", resource_type="google_compute_instance",
                        resource_id=inst.get("selfLink", f"projects/{project}/zones/{zone}/instances/{inst['name']}"),
                        resource_name=inst["name"], region="-".join(zone.split("-")[:-1]), account_id=project,
                        config=config, tags=labels,
                    ))
            req = compute.instances().aggregatedList_next(previous_request=req, previous_response=resp)
        return results

    # ── IAM Bindings ─────────────────────────────────────────────────────────

    def _discover_iam_bindings(self, cred, project: str) -> list[DiscoveredResource]:
        from googleapiclient.discovery import build

        crm = build("cloudresourcemanager", "v1", credentials=cred)
        policy = crm.projects().getIamPolicy(resource=project, body={}).execute()
        results = []
        for binding in policy.get("bindings", []):
            role = binding["role"]
            members = binding.get("members", [])
            config = {
                "role": role,
                "members": members,
                "member_count": len(members),
                "has_all_users": "allUsers" in members,
                "has_all_authenticated_users": "allAuthenticatedUsers" in members,
                "is_owner_role": role == "roles/owner",
                "is_editor_role": role == "roles/editor",
                "is_privileged": role in ("roles/owner", "roles/editor", "roles/iam.securityAdmin"),
            }
            results.append(DiscoveredResource(
                provider="gcp", resource_type="google_project_iam_binding",
                resource_id=f"projects/{project}/iamPolicy/{role}",
                resource_name=role.split("/")[-1], region="global", account_id=project,
                config=config,
            ))
        return results

    # ── Simulated ─────────────────────────────────────────────────────────────

    def _simulated_resources(self) -> list[DiscoveredResource]:
        project = self._project_id or "my-gcp-project"

        def sample(rtype: str, path: str, name: str, region: str, **config) -> DiscoveredResource:
            return DiscoveredResource(
                provider="gcp", resource_type=rtype, resource_id=f"projects/{project}/{path}/{name}",
                resource_name=name, region=region, account_id=project, config={"name": name, **config},
            )

        return [
            sample(
                "google_storage_bucket", "buckets", f"prod-data-{project}", "US",
                storage_class="STANDARD", versioning_enabled=True, uniform_bucket_level_access=True,
                public_access_prevention="enforced", logging_enabled=True, public_members=[],
            ),
            sample(
                "google_storage_bucket", "buckets", f"dev-temp-{project}", "US",
                storage_class="STANDARD", versioning_enabled=False, uniform_bucket_level_access=False,
                public_access_prevention="inherited", logging_enabled=False,
                public_members=[{"role": "roles/storage.objectViewer", "member": "allUsers"}],
            ),
            sample(
                "google_compute_firewall", "global/firewalls", "allow-all-ingress", "global",
                network="default", direction="INGRESS", priority=1000, source_ranges=["0.0.0.0/0"],
                allowed=[{"protocol": "tcp", "ports": ["22", "3389"]}], disabled=False,
            ),
            sample(
                "google_sql_database_instance", "instances", "prod-sql-main", "us-central1",
                database_version="POSTGRES_15", tier="db-custom-4-16384", availability_type="REGIONAL",
                ssl_mode="ALLOW_UNENCRYPTED_AND_ENCRYPTED", require_ssl=False, ipv4_enabled=True,
                authorized_networks=["0.0.0.0/0"], backup_enabled=True, point_in_time_recovery_enabled=False,
                deletion_protection=False,
            ),
            sample(
                "google_project_iam_binding", "iamPolicy", "roles/editor", "global",
                role="roles/editor", members=["user:dev@example.com", "allAuthenticatedUsers"], member_count=2,
                has_all_users=False, has_all_authenticated_users=True, is_editor_role=True, is_privileged=True,
            ),
        ]
