#!/usr/bin/env python3
"""Teste da tela Servidor do painel: opcao "Bloquear destinos privados" (--block-private).

Sem rede, sem systemd e sem o wg-server-manager: troca run_mgr por respostas fixas e
confere o HTML e os argumentos que cada formulario manda para o script.
"""
import importlib.util
import json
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


def estado(block_private):
    """JSON de 'wg-server-manager json'; block_private=None imita o script anterior a 1.6.0."""
    srv = {"address": "10.99.0.1/24", "network": "10.99.0.0/24", "port": 51820, "endpoint": "vpn.exemplo.com.br:51820",
           "dns": "", "lans": "", "nat_if": "eth0", "isolate": "yes", "keepalive": 25, "mtu": 1420,
           "created": "2026-12-11 10:00:00", "public_key": "chave-publica-de-teste", "up": True, "service": "active"}
    if block_private is not None:
        srv["block_private"] = block_private
    return json.dumps({"iface": "wg0", "exists": True, "now": 1, "server": srv, "peers": []})


class Fabrica:
    """Monta um Handler com tudo que toca rede, sessao e disco trocado por stubs."""

    def __init__(self, mod):
        self.mod = mod
        self.chamadas = []
        self.json_estado = ""

        def fake_run_mgr(_iface, *args, **_kwargs):
            self.chamadas.append(args)
            if args[:1] == ("json",):
                return 0, self.json_estado, ""
            return 0, "[ok] feito\n", ""

        mod.run_mgr = fake_run_mgr
        mod.list_ifaces = lambda: ["wg0"]

    def handler(self, form=None, query=None):
        class H(self.mod.Handler):
            def __init__(self):
                self.out = None
                self.form = form or {}
                self.query = query or {}

            def csrf_input(self):
                return ""

            def page(self, _title, body, _iface, _msgs=()):
                return body

            def send_html(self, html, *_a, **_k):
                self.out = html

            def flash(self, _msgs):
                pass

            def redirect(self, *_a, **_k):
                pass

            def audit(self, *_a, **_k):
                pass

        return H()


def selecionada(html, campo):
    m = re.search(r'name="' + campo + r'">(.*?)</select>', html, re.DOTALL)
    if not m:
        return None
    s = re.search(r"<option selected>(\w+)</option>", m.group(1))
    return s.group(1) if s else None


def main() -> int:
    mod = load_panel()
    fab = Fabrica(mod)
    checks = {}

    # formulario de criar: campo presente e padrao "yes"
    h = fab.handler(query={"new": "1"})
    h.server_get()
    checks["criar: campo blockpriv existe"] = 'name="blockpriv"' in h.out
    checks["criar: padrao yes"] = selecionada(h.out, "blockpriv") == "yes"

    # servidor existente: valor atual aparece no cartao e no select
    for valor, esperado in (("yes", "yes"), ("no", "no"), (None, "no")):
        fab.json_estado = estado(valor)
        h = fab.handler(query={"i": "wg0"})
        h.server_get()
        rotulo = "script anterior a 1.6.0 (sem a chave)" if valor is None else f"block_private={valor}"
        checks[f"editar, {rotulo}: select"] = selecionada(h.out, "blockpriv") == esperado
        checks[f"editar, {rotulo}: cartao"] = bool(
            re.search(r'Bloqueio de privados</div><div class="v mono">' + esperado + "<", h.out))

    # POST criar: manda --block-private so com valor valido
    base = {"i": "wg0", "addr": "10.99.0.1/24", "port": "51820", "nat": "eth0", "isolate": "1"}
    for valor, manda in (("yes", True), ("no", True), ("talvez", False), (None, False)):
        fab.chamadas.clear()
        form = dict(base, **({"blockpriv": valor} if valor else {}))
        fab.handler(form=form).server_init_post()
        init = next(a for a in fab.chamadas if a[:1] == ("init",))
        tem = "--block-private" in init
        ok = tem == manda and (not manda or init[init.index("--block-private") + 1] == valor)
        checks[f"POST criar com blockpriv={valor}"] = ok

    # POST editar: idem, e nunca muda o estado se o campo nao veio (pagina antiga em cache)
    base = {"i": "wg0", "ep": "vpn.exemplo.com.br:51820", "nat": "eth0", "isolate": "yes", "ka": "25"}
    for valor, manda in (("yes", True), ("no", True), ("talvez", False), (None, False)):
        fab.chamadas.clear()
        form = dict(base, **({"blockpriv": valor} if valor else {}))
        fab.handler(form=form).server_set_post()
        setc = next(a for a in fab.chamadas if a[:2] == ("server", "set"))
        tem = "--block-private" in setc
        ok = tem == manda and (not manda or setc[setc.index("--block-private") + 1] == valor)
        checks[f"POST editar com blockpriv={valor}"] = ok

    falhas = [n for n, ok in checks.items() if not ok]
    for nome, ok in checks.items():
        print(("ok    " if ok else "FALHA ") + nome)
    return 1 if falhas else 0


if __name__ == "__main__":
    sys.exit(main())
