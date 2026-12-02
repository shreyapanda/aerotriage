import json

import pytest
import yaml

from aerotriage.config import ROOT, sandbox_settings
from aerotriage.gateway import Gateway
from aerotriage.pipeline import Pipeline
from aerotriage.providers import ProviderReply


class FakeProvider:
    """Returns whatever the responder function builds from the prompts."""

    name = "fake"
    model = "fake-1"

    def __init__(self, responder):
        self.responder = responder
        self.calls = 0

    def generate(self, system_prompt, user_prompt):
        self.calls += 1
        out = self.responder(self.calls, system_prompt, user_prompt)
        if isinstance(out, Exception):
            raise out
        if isinstance(out, ProviderReply):
            return out
        return ProviderReply(out)


@pytest.fixture()
def settings(tmp_path):
    return sandbox_settings(tmp_path)


@pytest.fixture()
def pipeline(settings):
    return Pipeline(settings)


@pytest.fixture(scope="module")
def batch(tmp_path_factory):
    """One full careful-persona batch shared by the tests in a module."""
    settings = sandbox_settings(tmp_path_factory.mktemp("batch"))
    pipe = Pipeline(settings)
    summary = pipe.run_batch()
    return pipe, summary


@pytest.fixture(scope="session")
def expected():
    return yaml.safe_load((ROOT / "data" / "expected.yaml").read_text(encoding="utf-8"))


def read_jsonl(path):
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def naive_pipeline(settings):
    return Pipeline(settings, gateway=Gateway(settings, persona="naive"))
