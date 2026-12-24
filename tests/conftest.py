import pytest

pytest_plugins = "pytest_homeassistant"


@pytest.fixture(autouse=True)
def auto_enable_custom_integrations(enable_custom_integrations):
    yield
