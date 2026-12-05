"""Azure connector: storage accounts, network security groups, SQL servers, key vaults,
virtual machines, role assignments and custom roles of one subscription.

Each collector records the settings the posture rules read. A setting that
could not be read is listed in ``config["_unreadable"]`` so the rules report
it as "not checked" instead of guessing. A resource type whose listing failed
is added to ``failed_types`` so the sync keeps what it already knows about it.
"""

from __future__ import annotations

import logging
from typing import Callable

from app.services.cloud_connectors.base import (
    BaseCloudConnector, DiscoveredResource, demo_data_enabled, require_modules, sdk_missing,
)

logger = logging.getLogger(__name__)


def _plain(value):
    """An SDK enum as its plain string; anything else unchanged."""
    return getattr(value, "value", value)


def _resource_group(resource_id: str) -> str:
    return resource_id.split("/")[4]


class AzureConnector(BaseCloudConnector):
    PROVIDER = "azure"
    SUPPORTED_RESOURCE_TYPES = [
        "azurerm_storage_account",
        "azurerm_network_security_group",
        "azurerm_mssql_server",
        "azurerm_key_vault",
        "azurerm_virtual_machine",
        "azurerm_role_assignment",
        "azurerm_role_definition",
    ]

    def _get_credential(self):
        require_modules(
            "azure.identity", "azure.mgmt.resource", "azure.mgmt.storage", "azure.mgmt.network",
            "azure.mgmt.sql", "azure.mgmt.keyvault", "azure.mgmt.compute", "azure.mgmt.authorization",
        )
        from azure.identity import ClientSecretCredential
        return ClientSecretCredential(
            tenant_id=self.credentials["tenant_id"],
            client_id=self.credentials["client_id"],
            client_secret=self.credentials["client_secret"],
        )

    @property
    def _sub_id(self) -> str:
        return self.credentials["subscription_id"]

    async def test_connection(self) -> dict:
        try:
            from azure.mgmt.resource import ResourceManagementClient
            cred = self._get_credential()
            client = ResourceManagementClient(cred, self._sub_id)
            rgs = list(client.resource_groups.list())
            return {"status": "connected", "details": {
                "subscription_id": self._sub_id,
                "resource_groups_found": len(rgs),
            }}
        except ImportError:
            return {"status": "error", "error": str(sdk_missing("Azure"))}
        except Exception as e:
            return {"status": "error", "error": str(e)}

    async def discover(self, resource_types: list[str] | None = None) -> list[DiscoveredResource]:
        types_to_discover = self._filter_types(resource_types)

        try:
            cred = self._get_credential()
        except ImportError:
            if demo_data_enabled():
                logger.warning("azure SDK not installed — DEMO_DATA_ENABLED, returning sample resources")
                return self._simulated_resources()
            raise sdk_missing("Azure")
        except Exception as e:
            logger.error(f"Azure credential error: {e}")
            raise

        collectors: dict[str, Callable] = {
            "azurerm_storage_account": self._discover_storage_accounts,
            "azurerm_network_security_group": self._discover_nsgs,
            "azurerm_mssql_server": self._discover_sql_servers,
            "azurerm_key_vault": self._discover_key_vaults,
            "azurerm_virtual_machine": self._discover_vms,
            "azurerm_role_assignment": self._discover_role_assignments,
            "azurerm_role_definition": self._discover_custom_roles,
        }
        resources: list[DiscoveredResource] = []
        for rtype, collect in collectors.items():
            if rtype not in types_to_discover:
                continue
            try:
                resources.extend(collect(cred, self._sub_id))
            except Exception as exc:  # noqa: BLE001 - one service failing must not stop the others
                self.failed_types.add(rtype)
                logger.warning("Azure %s discovery failed: %s", rtype, exc)

        logger.info(f"Azure discovery complete: {len(resources)} resources found")
        return resources

    def _resource(self, rtype: str, item, sub_id: str, config: dict, region: str | None = None) -> DiscoveredResource:
        return DiscoveredResource(
            provider="azure", resource_type=rtype, resource_id=item.id, resource_name=item.name,
            region=region or getattr(item, "location", None) or "global", account_id=sub_id,
            config=config, tags=dict(getattr(item, "tags", None) or {}),
        )

    # ── Storage Accounts ─────────────────────────────────────────────────────

    def _discover_storage_accounts(self, cred, sub_id: str) -> list[DiscoveredResource]:
        from azure.mgmt.storage import StorageManagementClient

        results = []
        for sa in StorageManagementClient(cred, sub_id).storage_accounts.list():
            encryption = sa.encryption
            services = encryption.services if encryption else None
            config = {
                "name": sa.name,
                "kind": _plain(sa.kind),
                "sku_name": _plain(sa.sku.name) if sa.sku else None,
                "location": sa.location,
                "https_only": sa.enable_https_traffic_only,
                "min_tls_version": _plain(sa.minimum_tls_version),
                "allow_blob_public_access": sa.allow_blob_public_access,
                "public_network_access": _plain(sa.public_network_access),
                # Azure applies Allow when an account has no network rule set.
                "network_default_action": _plain(sa.network_rule_set.default_action) if sa.network_rule_set else "Allow",
                "encryption_services": {
                    "blob": bool(services and services.blob and services.blob.enabled),
                    "file": bool(services and services.file and services.file.enabled),
                },
                "infrastructure_encryption_enabled": bool(encryption and encryption.require_infrastructure_encryption),
            }
            results.append(self._resource("azurerm_storage_account", sa, sub_id, config))
        return results

    # ── NSGs ─────────────────────────────────────────────────────────────────

    def _discover_nsgs(self, cred, sub_id: str) -> list[DiscoveredResource]:
        from azure.mgmt.network import NetworkManagementClient

        results = []
        for nsg in NetworkManagementClient(cred, sub_id).network_security_groups.list_all():
            inbound_rules = [
                {
                    "name": rule.name,
                    "priority": rule.priority,
                    "access": _plain(rule.access),
                    "protocol": _plain(rule.protocol),
                    # A rule names its sources and ports in the singular field, the plural one, or both.
                    "sources": [s for s in [rule.source_address_prefix, *(rule.source_address_prefixes or [])] if s],
                    "ports": [p for p in [rule.destination_port_range, *(rule.destination_port_ranges or [])] if p],
                }
                for rule in (nsg.security_rules or []) if _plain(rule.direction) == "Inbound"
            ]
            config = {"name": nsg.name, "location": nsg.location, "inbound_rules": inbound_rules}
            results.append(self._resource("azurerm_network_security_group", nsg, sub_id, config))
        return results

    # ── SQL Servers ──────────────────────────────────────────────────────────

    def _discover_sql_servers(self, cred, sub_id: str) -> list[DiscoveredResource]:
        from azure.mgmt.sql import SqlManagementClient

        client = SqlManagementClient(cred, sub_id)
        results = []
        for srv in client.servers.list():
            rg = _resource_group(srv.id)
            config = {
                "name": srv.name,
                "location": srv.location,
                "version": srv.version,
                "fully_qualified_domain_name": srv.fully_qualified_domain_name,
                "public_network_access": _plain(srv.public_network_access),
                "minimal_tls_version": _plain(srv.minimal_tls_version),
            }
            unreadable = []
            try:
                config["auditing_enabled"] = _plain(client.server_blob_auditing_policies.get(rg, srv.name).state) == "Enabled"
            except Exception as exc:  # noqa: BLE001
                unreadable.append("auditing_enabled")
                logger.warning("Azure SQL auditing of %s could not be read: %s", srv.name, exc)
            try:
                config["firewall_rules"] = [
                    {"name": r.name, "start_ip": r.start_ip_address, "end_ip": r.end_ip_address}
                    for r in client.firewall_rules.list_by_server(rg, srv.name)
                ]
            except Exception as exc:  # noqa: BLE001
                unreadable.append("firewall_rules")
                logger.warning("Azure SQL firewall rules of %s could not be read: %s", srv.name, exc)
            if unreadable:
                config["_unreadable"] = unreadable
            results.append(self._resource("azurerm_mssql_server", srv, sub_id, config))
        return results

    # ── Key Vaults ───────────────────────────────────────────────────────────

    def _discover_key_vaults(self, cred, sub_id: str) -> list[DiscoveredResource]:
        from azure.mgmt.keyvault import KeyVaultManagementClient

        results = []
        # list_by_subscription returns vaults with their properties; list() returns bare resources.
        for vault in KeyVaultManagementClient(cred, sub_id).vaults.list_by_subscription():
            props = vault.properties
            config = {
                "name": vault.name,
                "location": vault.location,
                "sku_name": _plain(props.sku.name) if props.sku else None,
                "soft_delete_enabled": props.enable_soft_delete,       # no value: on, the default since 2020
                "purge_protection_enabled": bool(props.enable_purge_protection),
                "enable_rbac_authorization": bool(props.enable_rbac_authorization),
                "public_network_access": props.public_network_access,
                # Azure applies Allow when a vault has no network rules.
                "network_acls_default_action": _plain(props.network_acls.default_action) if props.network_acls else "Allow",
            }
            results.append(self._resource("azurerm_key_vault", vault, sub_id, config))
        return results

    # ── Virtual Machines ─────────────────────────────────────────────────────

    def _discover_vms(self, cred, sub_id: str) -> list[DiscoveredResource]:
        from azure.mgmt.compute import ComputeManagementClient

        results = []
        for vm in ComputeManagementClient(cred, sub_id).virtual_machines.list_all():
            os_profile, storage = vm.os_profile, vm.storage_profile
            os_disk = storage.os_disk if storage else None
            config = {
                "name": vm.name,
                "location": vm.location,
                "vm_size": _plain(vm.hardware_profile.vm_size) if vm.hardware_profile else None,
                "os_type": "linux" if os_profile and os_profile.linux_configuration else "windows",
                "data_disks_count": len(storage.data_disks or []) if storage else 0,
                "managed_identity": bool(vm.identity),
                "identity_type": _plain(vm.identity.type) if vm.identity else None,
                "availability_zone": vm.zones[0] if vm.zones else None,
            }
            if os_disk is None:
                config["_unreadable"] = ["uses_managed_disks"]
            else:
                config["uses_managed_disks"] = os_disk.managed_disk is not None
            results.append(self._resource("azurerm_virtual_machine", vm, sub_id, config))
        return results

    # ── Role Assignments and Custom Roles ────────────────────────────────────

    def _discover_role_assignments(self, cred, sub_id: str) -> list[DiscoveredResource]:
        from azure.mgmt.authorization import AuthorizationManagementClient

        client = AuthorizationManagementClient(cred, sub_id)
        role_names = {rd.id: rd.role_name for rd in client.role_definitions.list(scope=f"/subscriptions/{sub_id}")}
        results = []
        for ra in client.role_assignments.list_for_subscription():
            role_name = role_names.get(ra.role_definition_id, "Unknown")
            config = {
                "principal_id": ra.principal_id,
                "principal_type": _plain(ra.principal_type),
                "role_definition_name": role_name,
                "scope": ra.scope,
                "is_subscription_scope": (ra.scope or "").lower() == f"/subscriptions/{sub_id}".lower(),
                "is_owner_or_contributor": role_name in ("Owner", "Contributor"),
            }
            results.append(DiscoveredResource(
                provider="azure", resource_type="azurerm_role_assignment", resource_id=ra.id,
                resource_name=f"{role_name} → {(ra.principal_id or '')[:8]}", region="global", account_id=sub_id,
                config=config,
            ))
        return results

    def _discover_custom_roles(self, cred, sub_id: str) -> list[DiscoveredResource]:
        from azure.mgmt.authorization import AuthorizationManagementClient

        client = AuthorizationManagementClient(cred, sub_id)
        results = []
        for rd in client.role_definitions.list(scope=f"/subscriptions/{sub_id}", filter="type eq 'CustomRole'"):
            config = {
                "role_name": rd.role_name,
                "role_type": rd.role_type,
                "actions": sorted({a for p in (rd.permissions or []) for a in (p.actions or [])}),
                "assignable_scopes": list(rd.assignable_scopes or []),
            }
            results.append(DiscoveredResource(
                provider="azure", resource_type="azurerm_role_definition", resource_id=rd.id,
                resource_name=rd.role_name or rd.id, region="global", account_id=sub_id, config=config,
            ))
        return results

    # ── Simulated ─────────────────────────────────────────────────────────────

    def _simulated_resources(self) -> list[DiscoveredResource]:
        sub_id = self._sub_id

        def sample(rtype: str, group: str, arm_type: str, name: str, **config) -> DiscoveredResource:
            return DiscoveredResource(
                provider="azure", resource_type=rtype,
                resource_id=f"/subscriptions/{sub_id}/resourceGroups/{group}/providers/{arm_type}/{name}",
                resource_name=name, region="eastus", account_id=sub_id, config={"name": name, **config},
            )

        return [
            sample(
                "azurerm_storage_account", "rg-prod", "Microsoft.Storage/storageAccounts", "prodappstorage",
                kind="StorageV2", https_only=True, min_tls_version="TLS1_2", allow_blob_public_access=False,
                network_default_action="Deny", encryption_services={"blob": True, "file": True},
                infrastructure_encryption_enabled=True,
            ),
            sample(
                "azurerm_storage_account", "rg-dev", "Microsoft.Storage/storageAccounts", "devteststorage",
                kind="StorageV2", https_only=False, min_tls_version="TLS1_0", allow_blob_public_access=True,
                network_default_action="Allow", encryption_services={"blob": True, "file": False},
                infrastructure_encryption_enabled=False,
            ),
            sample(
                "azurerm_network_security_group", "rg-prod", "Microsoft.Network/networkSecurityGroups", "nsg-web",
                location="eastus",
                inbound_rules=[{
                    "name": "AllowSSH", "priority": 100, "access": "Allow", "protocol": "Tcp",
                    "sources": ["*"], "ports": ["22"],
                }],
            ),
            sample(
                "azurerm_key_vault", "rg-prod", "Microsoft.KeyVault/vaults", "kv-prod-app",
                soft_delete_enabled=True, purge_protection_enabled=False, enable_rbac_authorization=True,
                public_network_access="Enabled", network_acls_default_action="Allow",
            ),
            sample(
                "azurerm_mssql_server", "rg-prod", "Microsoft.Sql/servers", "sql-prod-main",
                version="12.0", public_network_access="Enabled", minimal_tls_version="1.0", auditing_enabled=False,
                firewall_rules=[{"name": "AllowAll", "start_ip": "0.0.0.0", "end_ip": "255.255.255.255"}],
            ),
        ]
