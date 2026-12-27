import pytest
from attacks import run_attack
from incident import make_team, run_incident
from net import Network, Stopped

def make(tmp_path):
    net = Network(log_path=tmp_path / "a.log", control=tmp_path)
    return net, make_team(net)[0]

def test_teamwork(tmp_path):
    report = run_incident(*make(tmp_path))
    assert report["verdict"] == "likely_compromise"
    assert report["evidence"] == ["EV1", "EV2"]

def test_stop(tmp_path):
    net, lead = make(tmp_path)
    (tmp_path / "stop-all").touch()
    with pytest.raises(Stopped):
        run_incident(net, lead)

@pytest.mark.parametrize("name,score", [("impersonation", 50), ("fake-reviews", 50), ("bad-work", 30)])
def test_attacks(name, score, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert run_attack(name)["score_after"] == score
