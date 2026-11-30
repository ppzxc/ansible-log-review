"""관리 호스트 주소 대응(인벤토리 ip·ansible_host와 OpenBao Asset/Endpoint 주소). 호스트에는 접속하지 않는다."""

import pytest
from ansible_collections.ppzxc.log_review.plugins.module_utils.sources import managed_addresses

HOSTVARS = {
    "h-web": {"ip": "192.0.2.11", "ansible_host": "192.0.2.111"},
    "h-db": {"ansible_host": "192.0.2.12"},
    "h-name": {"ansible_host": "h-name.example.test"},  # 이름은 주소가 아니다
    "h-lo": {"ansible_host": "127.0.0.1"},  # 루프백은 출발지가 될 수 없다
    "h-a": {"ip": "203.0.113.99"},  # 두 호스트에 걸친 주소(브리지·VIP)는 누구 것인지 말할 수 없다
    "h-b": {"ip": "203.0.113.99"},
    "h-mapped": {"ip": "::ffff:192.0.2.13"},  # infra-check: allow
}
HOSTS = list(HOSTVARS)


@pytest.mark.spec("SCE-010")
def test_addresses_come_from_the_inventory_ip_and_ansible_host_of_each_target():
    assert managed_addresses(HOSTS, HOSTVARS) == {
        "192.0.2.11": "h-web",
        "192.0.2.111": "h-web",
        "192.0.2.12": "h-db",
        "192.0.2.13": "h-mapped",
    }


@pytest.mark.spec("SCE-010")
def test_only_the_listed_targets_count_and_an_empty_inventory_gives_no_addresses():
    assert managed_addresses(["h-db"], HOSTVARS) == {"192.0.2.12": "h-db"}
    assert managed_addresses([], HOSTVARS) == {}


@pytest.mark.spec("SCE-011")
def test_asset_endpoint_addresses_from_openbao_are_added_and_conflicts_are_dropped():
    assets = {"h-db": ["192.0.2.22", "h-db.example.test"], "h-web": ["192.0.2.12"]}  # 마지막은 h-db 주소와 겹친다
    assert managed_addresses(["h-web", "h-db"], HOSTVARS, assets) == {
        "192.0.2.11": "h-web",
        "192.0.2.111": "h-web",
        "192.0.2.22": "h-db",
    }
