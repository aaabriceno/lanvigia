from tests.web.test_device_routes import HEADERS, _Env, env  # noqa: F401

from lanmon.program_check import ProgramCheck
from lanmon.programs import Destination, Program, ProgramsUnavailable
from lanmon.web import server


def test_programs_with_their_site(env, monkeypatch):  # noqa: F811
    env.engine.db.save_dns_answers([
        {"domain": "viejo.example", "ip": "192.0.2.80", "timestamp": 1.0},
        {"domain": "nuevo.example", "ip": "192.0.2.80", "timestamp": 2.0},
    ])

    def fake(find_domains):
        domains = find_domains(["192.0.2.80", "192.0.2.81"])
        assert domains == {"192.0.2.80": "nuevo.example"}
        site = Destination("192.0.2.80", 443, "TCP", "open", 1, None, domains["192.0.2.80"])
        return [Program("navegador", "/usr/bin/navegador", destinations=[site])]

    monkeypatch.setattr(server, "read_programs", fake)
    [program] = env.client.get("/api/programs", headers=HEADERS).json()
    assert program["name"] == "navegador" and program["destinations"][0]["domain"] == "nuevo.example"
    assert env.client.get("/api/programs").status_code == 401

    def refuse(find_domains):
        raise ProgramsUnavailable("No se puede.")

    monkeypatch.setattr(server, "read_programs", refuse)
    reply = env.client.get("/api/programs", headers=HEADERS)
    assert (reply.status_code, reply.json()["detail"]) == (503, "No se puede.")


def test_programs_need_the_app_unlocked(tmp_path):
    assert _Env(tmp_path).client.get("/api/programs", headers=HEADERS).status_code == 409


def test_only_listed_programs_can_be_verified(env, monkeypatch):  # noqa: F811
    monkeypatch.setattr(server, "read_programs", lambda find_domains: [Program("x", "/usr/bin/x", pids=[7])])
    monkeypatch.setattr(server, "check_program", lambda path, pids: ProgramCheck("verified", "ab", f"{path}{pids}"))

    def verify(path, headers=HEADERS):
        return env.client.post("/api/programs/verify", json={"path": path}, headers=headers)

    assert verify("/usr/bin/x").json()["source"] == "/usr/bin/x(7,)"
    assert verify("/etc/hostname").status_code == 404
    assert verify("/usr/bin/x", headers={}).status_code == 401
