import pytest

from app.manager import IpfixManager
from app.storage import BodyStore


@pytest.fixture
def manager(tmp_path):
    store = BodyStore(tmp_path / "spill", mem_spill_threshold=4096)
    return IpfixManager(store, limit_bytes=128 * 1024)
