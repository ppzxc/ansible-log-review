import pytest
from ansible_collections.ppzxc.log_review.plugins.module_utils import model as model_module


@pytest.fixture(autouse=True)
def _no_device_extends(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """장비 몫(devices.EXTENDS)은 ``@pytest.mark.devices`` 시험만 켠다. 나머지는 서버 몫의 상태를 그대로 본다."""
    if request.node.get_closest_marker("devices") is None:
        monkeypatch.setattr(model_module, "EXTENDS", {})
