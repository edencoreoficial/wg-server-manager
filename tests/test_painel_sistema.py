#!/usr/bin/env python3
"""Teste da tela Sistema do painel, sem rede, sem systemd e sem o wg-server-manager.

Troca run_mgr e systemctl_value por respostas fixas e confere o HTML gerado. Pega
regressao como a da 1.1.1, em que uma leitura sobrescrevia a outra e a tela perdia
a versao instalada e o resultado da ultima atualizacao.
"""
import importlib.util
import pathlib
import re
import sys

PANEL = pathlib.Path(__file__).resolve().parents[1] / "panel" / "wgm-panel.py"


def load_panel():
    spec = importlib.util.spec_from_file_location("wgmpanel", PANEL)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.CFG["base_path"] = ""
    return mod


def render(mod, token: str, unit: str) -> str:
    def fake_run_mgr(_iface, *args, **_kwargs):
        if args[:2] == ("update", "--status"):
            return 0, ("[i] Versao instalada: 1.5.2\n"
                       "[ok] Ultima atualizacao (2026-12-11 20:45:00): 1.5.1 -> 1.5.2. Backup: x\n"), ""
        if args[:2] == ("update", "--state"):
            return 0, token + "\n", ""
        if args[:1] == ("version",):
            return 0, "wg-server-manager 1.5.2\n", ""
        return 0, "", ""

    class Handler(mod.Handler):
        def __init__(self):
            self.out = None

        def csrf_input(self):
            return ""

        def page(self, _title, body, _iface):
            return body

        def send_html(self, html):
            self.out = html

    mod.run_mgr = fake_run_mgr
    mod.systemctl_value = lambda _unit, _prop: unit
    mod.list_ifaces = lambda: ["wg0"]
    handler = Handler()
    handler.system_get()
    return handler.out


def main() -> int:
    mod = load_panel()
    html = render(mod, "ok", "inactive")
    checks = {
        "cartao com a versao do wg-server-manager":
            re.search(r'wg-server-manager</div><div class="v mono">1\.5\.2<', html) is not None,
        "cartao com a versao do painel":
            re.search(r'Painel</div><div class="v mono">' + re.escape(mod.VERSION) + "<", html) is not None,
        "linha Versao instalada (update --status)": "Versao instalada: 1.5.2" in html,
        "linha do resultado da ultima atualizacao": "1.5.1 -&gt; 1.5.2" in html,
        "estado Concluida": "Concluída" in html,
        "sem o estado cru da unit": "inactive" not in html,
    }
    estados = {
        ("nenhuma", "inactive"): "Nenhuma em andamento",
        ("erro", "inactive"): "Falhou na última tentativa",
        ("andamento", "activating"): "Em andamento",
        ("andamento", "inactive"): "Interrompida",
    }
    for (token, unit), texto in estados.items():
        checks[f"estado {token}/{unit}"] = texto in render(mod, token, unit)
    falhas = [nome for nome, ok in checks.items() if not ok]
    for nome, ok in checks.items():
        print(("ok    " if ok else "FALHA ") + nome)
    return 1 if falhas else 0


if __name__ == "__main__":
    sys.exit(main())
