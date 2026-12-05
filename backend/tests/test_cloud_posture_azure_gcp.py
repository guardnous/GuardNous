"""Cloud posture for Azure and Google Cloud: collectors, rules and how findings are kept.

Nothing here calls a cloud. The Azure collectors are fed objects of the Azure
SDK's own model classes, and the Google Cloud responses are checked field by
field against the API descriptions shipped with the Google client library, so
a setting name that does not exist in the real API fails the test.
"""
import asyncio
import json
import os
from types import SimpleNamespace

import googleapiclient
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.models.cloud_resource import CloudResource
from app.models.finding import Finding
from app.services.agents.tools import ToolContext, execute_tool
from app.services.cloud_connectors.azure_connector import AzureConnector
from app.services.cloud_connectors.base import DiscoveredResource
from app.services.cloud_connectors.gcp_connector import GCPConnector
from app.services.cloud_posture.engine import evaluate_account
from app.services.cloud_posture.rules import RULES, evaluate, port_spec_covers
from app.tasks.cloud_sync import _persist_resources_sync
from tests.test_agent_runtime import _user

SUB = "00000000-1111-2222-3333-444444444444"
PROJECT = "acme-prod"
RG = f"/subscriptions/{SUB}/resourceGroups/rg-app/providers"


def _set(model, **attributes):
    """Set attributes the SDK fills from a response and its constructors ignore (id, name, ...)."""
    for key, value in attributes.items():
        assert key in model._attribute_map, f"{type(model).__name__} has no attribute {key}"
        setattr(model, key, value)
    return model


def _named(model, kind: str, name: str, **attributes):
    return _set(model, id=f"{RG}/{kind}/{name}", name=name, **attributes)


def _discover(connector, rtype: str) -> list[DiscoveredResource]:
    return asyncio.run(connector.discover([rtype]))


def _dicts(discovered: list[DiscoveredResource]) -> list[dict]:
    return [
        {"resource_id": d.resource_id, "resource_name": d.resource_name, "resource_type": d.resource_type,
         "region": d.region, "account_id": d.account_id, "config": d.config}
        for d in discovered
    ]


def _r(rtype: str, name: str, **config) -> dict:
    return {"resource_id": f"id:{rtype}:{name}", "resource_name": name, "resource_type": rtype, "region": "global",
            "account_id": "acct", "config": config}


def _status(resources: list[dict]) -> dict[tuple[str, str], str]:
    return {(r.rule.id, r.resource["resource_name"]): r.status for r in evaluate(resources)}


def _failed(resources: list[dict]) -> set[tuple[str, str]]:
    return {key for key, status in _status(resources).items() if status == "fail"}


# ── Azure collectors, fed the SDK's own models ──────────────────────

@pytest.fixture
def azure(monkeypatch):
    """An AzureConnector whose management clients return the given SDK model objects."""
    import azure.mgmt.authorization
    import azure.mgmt.compute
    import azure.mgmt.keyvault
    import azure.mgmt.network
    import azure.mgmt.sql
    import azure.mgmt.storage

    served: dict[str, object] = {}

    def client(name):
        return lambda cred, sub: served[name]

    monkeypatch.setattr(azure.mgmt.storage, "StorageManagementClient", client("storage"))
    monkeypatch.setattr(azure.mgmt.network, "NetworkManagementClient", client("network"))
    monkeypatch.setattr(azure.mgmt.sql, "SqlManagementClient", client("sql"))
    monkeypatch.setattr(azure.mgmt.keyvault, "KeyVaultManagementClient", client("keyvault"))
    monkeypatch.setattr(azure.mgmt.compute, "ComputeManagementClient", client("compute"))
    monkeypatch.setattr(azure.mgmt.authorization, "AuthorizationManagementClient", client("authorization"))
    connector = AzureConnector({"subscription_id": SUB, "tenant_id": "t", "client_id": "c", "client_secret": "s"})
    monkeypatch.setattr(connector, "_get_credential", lambda: object())
    connector.served = served
    return connector


def test_azure_storage_settings_are_read_from_where_the_sdk_keeps_them(azure):
    from azure.mgmt.storage import models as m

    weak = _named(m.StorageAccount(
        location="eastus", enable_https_traffic_only=False, minimum_tls_version="TLS1_0", allow_blob_public_access=True,
    ), "Microsoft.Storage/storageAccounts", "weak",
        encryption=m.Encryption(services=m.EncryptionServices(blob=m.EncryptionService(enabled=True))))
    strong = _named(m.StorageAccount(
        location="eastus", enable_https_traffic_only=True, minimum_tls_version="TLS1_2", allow_blob_public_access=False,
    ), "Microsoft.Storage/storageAccounts", "strong",
        network_rule_set=m.NetworkRuleSet(default_action="Deny"),
        encryption=m.Encryption(require_infrastructure_encryption=True))
    old = _named(m.StorageAccount(location="eastus", enable_https_traffic_only=True, minimum_tls_version="TLS1_2"),
                 "Microsoft.Storage/storageAccounts", "old")           # predates the public access setting
    azure.served["storage"] = SimpleNamespace(storage_accounts=SimpleNamespace(list=lambda: [weak, strong, old]))

    found = _discover(azure, "azurerm_storage_account")
    config = {d.resource_name: d.config for d in found}

    assert config["strong"]["infrastructure_encryption_enabled"] is True     # lives on encryption, not on the account
    assert config["weak"]["network_default_action"] == "Allow"               # no rule set: Azure allows all networks
    status = _status(_dicts(found))
    assert {rule for (rule, name), s in status.items() if name == "weak" and s == "fail"} == {
        "GN-AZURE-STG-001", "GN-AZURE-STG-002", "GN-AZURE-STG-003", "GN-AZURE-STG-004", "GN-AZURE-STG-005",
    }
    assert not [key for key, s in status.items() if key[1] == "strong" and s != "pass"]
    assert status[("GN-AZURE-STG-001", "old")] == "unknown"                  # no value from Azure: not judged


def test_azure_network_rules_keep_plural_fields_and_priority_decides(azure):
    from azure.mgmt.network import models as m

    def rule(name, priority, access, ports=None, port=None, sources=None, source=None, protocol="Tcp"):
        return _set(m.SecurityRule(
            priority=priority, access=access, direction="Inbound", protocol=protocol, source_address_prefix=source,
            source_address_prefixes=sources, destination_port_range=port, destination_port_ranges=ports,
        ), name=name)

    def nsg(name, *rules):
        return _named(m.NetworkSecurityGroup(location="eastus", security_rules=list(rules)),
                      "Microsoft.Network/networkSecurityGroups", name)

    outbound = m.SecurityRule(priority=100, access="Allow", direction="Outbound", protocol="*",
                              source_address_prefix="*", destination_port_range="*")
    azure.served["network"] = SimpleNamespace(network_security_groups=SimpleNamespace(list_all=lambda: [
        nsg("range", rule("admin", 100, "Allow", ports=["20-25", "3389"], sources=["10.0.0.0/8", "Internet"])),
        nsg("denied-first", rule("deny-ssh", 100, "Deny", port="22", source="*"), rule("allow-all", 200, "Allow", port="*", source="*")),
        nsg("private", rule("ssh", 100, "Allow", port="22", source="10.0.0.0/8"), outbound),
        nsg("udp", rule("dns", 100, "Allow", port="22", source="*", protocol="Udp")),
        nsg("database", rule("pg", 100, "Allow", port="5432", source="0.0.0.0/0")),
    ]))

    found = _discover(azure, "azurerm_network_security_group")
    failed = _failed(_dicts(found))

    assert {("GN-AZURE-NSG-001", "range"), ("GN-AZURE-NSG-002", "range")} <= failed       # 22 is inside 20-25
    assert ("GN-AZURE-NSG-001", "denied-first") not in failed                             # the Deny comes first
    assert ("GN-AZURE-NSG-002", "denied-first") in failed                                 # RDP is still open
    assert not [key for key in failed if key[1] in ("private", "udp")]
    assert [key for key in failed if key[1] == "database"] == [("GN-AZURE-NSG-003", "database")]
    assert len(next(d for d in found if d.resource_name == "private").config["inbound_rules"]) == 1


def test_azure_sql_firewall_and_an_unreadable_audit_setting(azure):
    from azure.mgmt.sql import models as m

    def server(name, **kw):
        return _named(m.Server(location="eastus", **kw), "Microsoft.Sql/servers", name)

    def firewall(name, start, end):
        return _set(m.FirewallRule(start_ip_address=start, end_ip_address=end), name=name)

    def audit(group, name):
        if name == "open":
            raise PermissionError("AuthorizationFailed")
        return m.ServerBlobAuditingPolicy(state="Enabled")

    rules = {
        "open": [firewall("everyone", "0.0.0.0", "255.255.255.255"), firewall("AllowAllWindowsAzureIps", "0.0.0.0", "0.0.0.0")],
        "closed": [firewall("office", "203.0.113.4", "203.0.113.4")],
    }
    azure.served["sql"] = SimpleNamespace(
        servers=SimpleNamespace(list=lambda: [
            server("open", public_network_access="Enabled", minimal_tls_version="1.0"),
            server("closed", public_network_access="Disabled", minimal_tls_version="1.2"),
        ]),
        server_blob_auditing_policies=SimpleNamespace(get=audit),
        firewall_rules=SimpleNamespace(list_by_server=lambda group, name: rules[name]),
    )

    status = _status(_dicts(_discover(azure, "azurerm_mssql_server")))

    assert {rule for (rule, name), s in status.items() if name == "open" and s == "fail"} == {
        "GN-AZURE-SQL-001", "GN-AZURE-SQL-003", "GN-AZURE-SQL-004", "GN-AZURE-SQL-005",
    }
    assert status[("GN-AZURE-SQL-002", "open")] == "unknown"       # could not be read: not reported as "auditing off"
    assert not [key for key, s in status.items() if key[1] == "closed" and s != "pass"]


def test_azure_key_vaults_are_listed_with_their_properties(azure):
    from azure.mgmt.keyvault import models as m

    def vault(name, **props):
        properties = m.VaultProperties(tenant_id="t", sku=m.Sku(family="A", name="standard"), **props)
        return _named(m.Vault(location="eastus", properties=properties), "Microsoft.KeyVault/vaults", name)

    def bare_list():
        raise AssertionError("vaults.list() returns resources without properties; list_by_subscription() must be used")

    azure.served["keyvault"] = SimpleNamespace(vaults=SimpleNamespace(list=bare_list, list_by_subscription=lambda: [
        vault("default"),
        vault("hardened", enable_purge_protection=True, enable_rbac_authorization=True,
              network_acls=m.NetworkRuleSet(default_action="Deny")),
    ]))

    found = _discover(azure, "azurerm_key_vault")
    failed = _failed(_dicts(found))

    assert azure.failed_types == set() and len(found) == 2
    assert {rule for rule, name in failed if name == "default"} == {"GN-AZURE-KV-001", "GN-AZURE-KV-002", "GN-AZURE-KV-003"}
    assert not [key for key in failed if key[1] == "hardened"]


def test_azure_disks_and_roles(azure):
    from azure.mgmt.authorization import models as am
    from azure.mgmt.compute import models as cm

    def vm(name, os_disk):
        return _named(cm.VirtualMachine(location="eastus", storage_profile=cm.StorageProfile(os_disk=os_disk)),
                      "Microsoft.Compute/virtualMachines", name)

    azure.served["compute"] = SimpleNamespace(virtual_machines=SimpleNamespace(list_all=lambda: [
        vm("managed", cm.OSDisk(create_option="FromImage", managed_disk=cm.ManagedDiskParameters())),
        vm("unmanaged", cm.OSDisk(create_option="FromImage", vhd=cm.VirtualHardDisk(uri="https://x/y.vhd"))),
    ]))

    def definition(name, role_type, actions, scopes):
        return _set(
            am.RoleDefinition(role_name=name, role_type=role_type, permissions=[am.Permission(actions=actions)],
                              assignable_scopes=scopes),
            id=f"/subscriptions/{SUB}/providers/Microsoft.Authorization/roleDefinitions/{name}",
        )

    owner = definition("Owner", "BuiltInRole", ["*"], ["/"])
    custom = [
        definition("Everything", "CustomRole", ["*"], [f"/subscriptions/{SUB}"]),
        definition("Readers", "CustomRole", ["*/read"], [f"/subscriptions/{SUB}"]),
        definition("GroupAdmin", "CustomRole", ["*"], [f"/subscriptions/{SUB}/resourceGroups/rg-app"]),
    ]

    def assignment(name, principal_type, scope):
        return _set(
            am.RoleAssignment(role_definition_id=owner.id, principal_id=f"{name}-0000", principal_type=principal_type),
            scope=scope, id=f"{scope}/providers/Microsoft.Authorization/roleAssignments/{name}",
        )

    azure.served["authorization"] = SimpleNamespace(
        role_definitions=SimpleNamespace(list=lambda scope, filter=None: custom if filter else [owner, *custom]),
        role_assignments=SimpleNamespace(list_for_subscription=lambda: [
            assignment("pipeline", "ServicePrincipal", f"/subscriptions/{SUB}"),
            assignment("person", "User", f"/subscriptions/{SUB}"),
            assignment("scoped", "ServicePrincipal", f"/subscriptions/{SUB}/resourceGroups/rg-app"),
        ]),
    )

    resources = _dicts(
        _discover(azure, "azurerm_virtual_machine") + _discover(azure, "azurerm_role_assignment")
        + _discover(azure, "azurerm_role_definition")
    )
    failed = _failed(resources)

    assert {name for rule, name in failed if rule == "GN-AZURE-VM-001"} == {"unmanaged"}
    assert {name for rule, name in failed if rule == "GN-AZURE-IAM-001"} == {"Owner → pipeline"}
    assert {name for rule, name in failed if rule == "GN-AZURE-IAM-002"} == {"Everything"}


def test_a_failing_azure_service_is_reported_and_the_others_still_run(azure):
    def denied():
        raise PermissionError("AuthorizationFailed")

    azure.served["storage"] = SimpleNamespace(storage_accounts=SimpleNamespace(list=denied))
    azure.served["network"] = SimpleNamespace(network_security_groups=SimpleNamespace(list_all=lambda: []))

    found = asyncio.run(azure.discover(["azurerm_storage_account", "azurerm_network_security_group"]))

    assert found == [] and azure.failed_types == {"azurerm_storage_account"}


# ── Google Cloud collectors, checked against the API descriptions ───

_DOCS = os.path.join(os.path.dirname(googleapiclient.__file__), "discovery_cache", "documents")


def _api(document: str, schema: str, value: dict) -> dict:
    """``value`` unchanged, after checking that every field in it exists in the real API's schema."""
    with open(os.path.join(_DOCS, document)) as handle:
        schemas = json.load(handle)["schemas"]

    def check(spec: dict, item, path: str):
        spec = schemas[spec["$ref"]] if "$ref" in spec else spec
        if isinstance(item, list):
            for element in item:
                check(spec.get("items", {}), element, path)
        elif isinstance(item, dict):
            properties = spec.get("properties")
            for key, child in item.items():
                if properties is None:                            # a free-form map such as labels
                    check(spec.get("additionalProperties", {}), child, f"{path}.{key}")
                    continue
                assert key in properties, f"{path}.{key} is not a field of {document}"
                check(properties[key], child, f"{path}.{key}")

    check({"$ref": schema}, value, schema)
    return value


class _Request:
    def __init__(self, pages: list, index: int = 0):
        self.pages, self.index = pages, index

    def execute(self):
        page = self.pages[self.index]
        if isinstance(page, Exception):
            raise page
        return page


class _Collection:
    def __init__(self, pages: list):
        self.pages = pages

    def list(self, **_):
        return _Request(self.pages)

    def list_next(self, previous_request, previous_response):
        following = previous_request.index + 1
        return _Request(self.pages, following) if following < len(self.pages) else None

    aggregatedList, aggregatedList_next, getIamPolicy = list, list_next, list


@pytest.fixture
def gcp(monkeypatch):
    """A GCPConnector whose API client serves the given pages per collection."""
    import googleapiclient.discovery

    served: dict[str, list] = {}
    service = SimpleNamespace(**{
        name: (lambda name=name: _Collection(served[name])) for name in ("firewalls", "instances", "projects")
    })
    monkeypatch.setattr(googleapiclient.discovery, "build", lambda api, version, credentials=None: service)
    connector = GCPConnector({"project_id": PROJECT, "service_account_json": {}})
    monkeypatch.setattr(connector, "_get_credentials", lambda: object())
    connector.served = served
    return connector


def test_gcp_firewall_rules_read_port_ranges_and_follow_pages(gcp):
    def firewall(name, allowed, sources=("0.0.0.0/0",), **extra):
        return _api("compute.v1.json", "Firewall", {
            "name": name, "direction": "INGRESS", "sourceRanges": list(sources), "allowed": allowed, **extra,
        })

    gcp.served["firewalls"] = [
        {"items": [
            firewall("range", [{"IPProtocol": "tcp", "ports": ["20-25"]}]),
            firewall("all-tcp", [{"IPProtocol": "tcp"}]),                       # no ports listed: every port
            firewall("off", [{"IPProtocol": "all"}], disabled=True),
        ]},
        {"items": [
            firewall("internal", [{"IPProtocol": "tcp", "ports": ["22"]}], sources=["10.0.0.0/8"]),
            firewall("web", [{"IPProtocol": "tcp", "ports": ["443"]}]),
            _api("compute.v1.json", "Firewall", {
                "name": "egress", "direction": "EGRESS", "destinationRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "all"}],
            }),
        ]},
    ]

    found = _discover(gcp, "google_compute_firewall")
    failed = _failed(_dicts(found))

    assert len(found) == 6                                                      # both pages were read
    assert {name for rule, name in failed if rule == "GN-GCP-FW-001"} == {"range", "all-tcp"}
    assert {name for rule, name in failed if rule == "GN-GCP-FW-002"} == {"all-tcp"}
    assert not [key for key in failed if key[1] in ("off", "internal", "web", "egress")]


def test_gcp_instances(gcp):
    default_account = "1234567-compute@developer.gserviceaccount.com"

    def instance(name, **fields):
        return _api("compute.v1.json", "Instance", {
            "name": name, "zone": f"projects/{PROJECT}/zones/us-central1-a", **fields,
        })

    gcp.served["instances"] = [{"items": {"zones/us-central1-a": {"instances": [
        instance(
            "legacy", canIpForward=True,
            networkInterfaces=[{"accessConfigs": [{"natIP": "198.51.100.7"}]}],
            serviceAccounts=[{"email": default_account, "scopes": ["https://www.googleapis.com/auth/cloud-platform"]}],
            metadata={"items": [{"key": "serial-port-enable", "value": "TRUE"}, {"key": "startup-script", "value": "export TOKEN=abc"}]},
            shieldedInstanceConfig={"enableSecureBoot": False, "enableVtpm": False, "enableIntegrityMonitoring": False},
        ),
        instance(
            "hardened", networkInterfaces=[{"network": "default"}],
            serviceAccounts=[{"email": f"app@{PROJECT}.iam.gserviceaccount.com", "scopes": ["https://www.googleapis.com/auth/cloud-platform"]}],
            metadata={"items": [{"key": "enable-oslogin", "value": "true"}]},
            shieldedInstanceConfig={"enableSecureBoot": True, "enableVtpm": True, "enableIntegrityMonitoring": True},
        ),
        instance(
            "gke-pool-1", canIpForward=True, networkInterfaces=[{"accessConfigs": [{"natIP": "198.51.100.8"}]}],
            serviceAccounts=[{"email": default_account, "scopes": ["https://www.googleapis.com/auth/cloud-platform"]}],
            shieldedInstanceConfig={"enableVtpm": True, "enableIntegrityMonitoring": True},
        ),
        instance(
            "win", networkInterfaces=[{"network": "default"}], serviceAccounts=[],
            disks=[{"boot": True, "licenses": ["https://www.googleapis.com/compute/v1/projects/windows-cloud/global/licenses/windows-server-2022-dc"]}],
            shieldedInstanceConfig={"enableVtpm": True, "enableIntegrityMonitoring": True},
        ),
    ]}}}]

    found = _discover(gcp, "google_compute_instance")
    failed = _failed(_dicts(found))
    legacy = next(d for d in found if d.resource_name == "legacy").config

    assert {rule for rule, name in failed if name == "legacy"} == {f"GN-GCP-GCE-00{n}" for n in range(1, 8)}
    assert not [key for key in failed if key[1] in ("hardened", "gke-pool-1", "win")]
    assert legacy["metadata"] == {"serial-port-enable": "TRUE"}                 # values of other keys are never stored
    assert "abc" not in json.dumps(legacy) and "startup-script" in legacy["metadata_items"]


def test_gcp_project_bindings_ignore_googles_own_service_agents(gcp):
    gcp.served["projects"] = [_api("cloudresourcemanager.v1.json", "Policy", {"bindings": [
        {"role": "roles/editor", "members": [
            "serviceAccount:1234567@cloudservices.gserviceaccount.com",                       # Google APIs service agent
            "serviceAccount:service-1234567@compute-system.iam.gserviceaccount.com",
        ]},
        {"role": "roles/owner", "members": [f"serviceAccount:deploy@{PROJECT}.iam.gserviceaccount.com", "user:someone@gmail.com"]},
        {"role": "roles/iam.serviceAccountUser", "members": ["user:dev@acme.example", "group:ops@acme.example"]},
        {"role": "roles/viewer", "members": ["allAuthenticatedUsers", "user:dev@acme.example"]},
    ]})]

    failed = _failed(_dicts(_discover(gcp, "google_project_iam_binding")))

    assert failed == {
        ("GN-GCP-IAM-001", "owner"), ("GN-GCP-IAM-002", "owner"),
        ("GN-GCP-IAM-003", "iam.serviceAccountUser"), ("GN-GCP-IAM-004", "viewer"),
    }


def test_gcp_buckets_are_public_only_when_their_permissions_say_so(gcp, monkeypatch):
    from google.api_core.iam import Policy
    from google.cloud import storage

    def bucket(name, policy, **properties):
        b = storage.Bucket(client=None, name=name)
        b._properties = {"name": name, "location": "US", **properties}

        def get_iam_policy(requested_policy_version=None):
            if isinstance(policy, Exception):
                raise policy
            out = Policy()
            out.version, out.bindings = 3, policy
            return out

        b.get_iam_policy = get_iam_policy
        return b

    everyone = [{"role": "roles/storage.objectViewer", "members": {"allUsers"}}]
    buckets = [
        bucket("site", everyone),
        bucket("locked", everyone, iamConfiguration={"publicAccessPrevention": "enforced", "uniformBucketLevelAccess": {"enabled": True}},
               versioning={"enabled": True}, logging={"logBucket": "logs"}),
        bucket("private", [{"role": "roles/storage.admin", "members": {"group:ops@acme.example"}}]),
        bucket("unreadable", PermissionError("storage.buckets.getIamPolicy denied")),
    ]
    monkeypatch.setattr(storage, "Client", lambda project=None, credentials=None: SimpleNamespace(list_buckets=lambda: buckets))

    status = _status(_dicts(_discover(gcp, "google_storage_bucket")))

    assert {name: status[("GN-GCP-GCS-001", name)] for name in ("site", "locked", "private", "unreadable")} == {
        "site": "fail", "locked": "pass", "private": "pass", "unreadable": "unknown",
    }
    assert not [key for key, s in status.items() if key[1] == "locked" and s != "pass"]
    assert status[("GN-GCP-GCS-002", "site")] == "fail"


def test_cloud_sql_rules():
    def sql(name, **config):
        return _r("google_sql_database_instance", name, **{
            "ipv4_enabled": True, "authorized_networks": [], "ssl_mode": None, "require_ssl": False,
            "backup_enabled": True, "deletion_protection": True, **config,
        })

    failed = _failed([
        sql("world", authorized_networks=["0.0.0.0/0"], ssl_mode="ALLOW_UNENCRYPTED_AND_ENCRYPTED", backup_enabled=False),
        sql("legacy-ssl", require_ssl=True),
        sql("private", ipv4_enabled=False, authorized_networks=["0.0.0.0/0"], ssl_mode="ENCRYPTED_ONLY"),
    ])

    assert {rule for rule, name in failed if name == "world"} == {"GN-GCP-SQL-001", "GN-GCP-SQL-002", "GN-GCP-SQL-003", "GN-GCP-SQL-004"}
    assert {rule for rule, name in failed if name == "legacy-ssl"} == {"GN-GCP-SQL-003"}
    assert not [key for key in failed if key[1] == "private"]


def test_demo_resources_have_the_shape_the_rules_read():
    for connector in (AzureConnector({"subscription_id": SUB}), GCPConnector({"project_id": PROJECT})):
        results = evaluate(_dicts(connector._simulated_resources()))
        assert results and not [r for r in results if r.status == "unknown"], connector.PROVIDER
        assert [r for r in results if r.status == "fail"] and [r for r in results if r.status == "pass"]


def test_port_specifications():
    assert port_spec_covers("20-25", 22) and port_spec_covers("*", 22) and port_spec_covers(22, 22)
    assert not port_spec_covers("23-25", 22) and not port_spec_covers("ssh", 22)


def test_every_rule_names_its_provider_and_resource_type():
    prefixes = {"aws": "aws_", "azure": "azurerm_", "gcp": "google_"}
    assert {r.provider for r in RULES} == set(prefixes)
    assert not [r.id for r in RULES if not r.resource_type.startswith(prefixes[r.provider])]


# ── findings, the API and the agent tools ───────────────────────────

async def _store(db, org_id, provider, account, resource: dict):
    db.add(CloudResource(
        organization_id=org_id, provider=provider, resource_type=resource["resource_type"],
        resource_id=resource["resource_id"], resource_name=resource["resource_name"], region="global",
        account_id=account, status="active", config=resource["config"],
    ))
    await db.commit()


OPEN_NSG = {"inbound_rules": [{"name": "ssh", "priority": 100, "access": "Allow", "protocol": "Tcp", "sources": ["*"], "ports": ["22"]}]}
OPEN_FIREWALL = {"direction": "INGRESS", "disabled": False, "source_ranges": ["0.0.0.0/0"], "allowed": [{"protocol": "tcp", "ports": ["3389"]}]}


async def test_azure_and_gcp_accounts_get_findings_with_their_own_benchmark(db_session, client):
    from app.models.cloud_account import CloudAccount

    user, headers = await _user(db_session, client)
    org = user.organization_id
    subscription = CloudAccount(organization_id=org, provider="azure", name="Prod sub", account_identifier=SUB, status="connected")
    project = CloudAccount(organization_id=org, provider="gcp", name="Prod project", account_identifier=PROJECT, status="connected")
    db_session.add_all([subscription, project])
    await _store(db_session, org, "azure", SUB, _r("azurerm_network_security_group", "nsg-web", **OPEN_NSG))
    await _store(db_session, org, "gcp", PROJECT, _r("google_compute_firewall", "allow-rdp", **OPEN_FIREWALL))

    azure_result = await evaluate_account(db_session, org, "azure", SUB)
    gcp_result = await evaluate_account(db_session, org, "gcp", PROJECT)

    assert (azure_result["evaluated"], azure_result["opened"]) == (True, 1)
    assert (gcp_result["evaluated"], gcp_result["opened"]) == (True, 1)
    findings = {f.rule_id: f for f in (await db_session.execute(select(Finding))).scalars().all()}
    assert findings["GN-AZURE-NSG-001"].metadata_["cis_azure_2_0"] == "6.2"
    assert findings["GN-GCP-FW-002"].metadata_["cis_gcp_2_0"] == "3.7"
    assert (findings["GN-AZURE-NSG-001"].cloud_provider, findings["GN-GCP-FW-002"].severity) == ("azure", "CRITICAL")

    one = (await client.get(f"/api/v1/cloud-posture?account_id={subscription.id}", headers=headers)).json()
    assert {r["provider"] for r in one["rules"]} == {"azure"}                  # an Azure account lists Azure rules only
    ssh = next(r for r in one["rules"] if r["rule_id"] == "GN-AZURE-NSG-001")
    assert (ssh["failing"], ssh["cis"], ssh["cis_benchmark"]) == (1, "6.2", "CIS Azure 2.0")
    assert [g["name"] for g in one["exposure"]["open_security_groups"]] == ["nsg-web"]

    overview = (await client.get("/api/v1/cloud-posture", headers=headers)).json()
    assert {r["provider"] for r in overview["rules"]} == {"azure", "gcp"} and overview["open_findings"] == 2

    exposure = json.loads(await execute_tool(ToolContext(db=db_session, organization_id=org), "internet_exposure", {}))
    assert {g["name"]: g["open_to_internet"] for g in exposure["open_security_groups"]} == {
        "nsg-web": ["SSH (22)"], "allow-rdp": ["RDP (3389)"],
    }


def test_resources_of_a_type_that_could_not_be_listed_are_kept():
    engine = create_engine("sqlite://")
    CloudResource.__table__.create(engine)
    account = SimpleNamespace(organization_id=1, provider="azure", account_identifier=SUB)

    def found(rtype, name):
        return DiscoveredResource(provider="azure", resource_type=rtype, resource_id=f"id:{name}", resource_name=name,
                                  region="eastus", account_id=SUB, config={})

    with Session(engine) as session:
        first = [found("azurerm_storage_account", "data"), found("azurerm_key_vault", "kv"), found("azurerm_key_vault", "old-kv")]
        _persist_resources_sync(session, account, first)

        # Next sync: storage could not be listed, and one key vault is really gone.
        stats = _persist_resources_sync(session, account, [found("azurerm_key_vault", "kv")], {"azurerm_storage_account"})

        assert stats["removed"] == 1
        assert sorted(session.execute(select(CloudResource.resource_name)).scalars()) == ["data", "kv"]
