#!/usr/bin/env bash
# Teste do bloqueio de destinos privados (--block-private) com trafego real.
#
# Seguranca por Design
#  - Privilegio: root (cria namespaces de rede e carrega nftables so dentro deles).
#  - Nao toca nas tabelas nem nas rotas do host: tudo roda em namespaces wgmt-*.
#  - Estado do script fica em diretorio temporario (WG_DIR); nenhuma chave real.
#  - Ao sair, por sucesso ou erro, remove namespaces e arquivos temporarios.
#
# Topologia (o gateway roda o wg-server-manager de verdade e carrega o fw.nft gerado):
#
#   cliente (c0 10.70.0.2) --- wgt (10.70.0.1) [gateway] wan0 (192.0.2.1) --- n0 (192.0.2.2) internet
#
# A "internet" tem destinos publicos e privados em lo. A veth do gateway se chama wgt
# porque o firewall gerado casa por nome de interface (iifname "wgt").
#
# Limite do teste: o kernel do runner pode nao ter o modulo WireGuard, entao a veth faz o
# papel do tunel. Por isso o gateway usa um "wg" de fachada SO para "syncconf" e "show"
# (nao se aplicam a uma veth); o resto vai para o wg real. O que o teste prova e o firewall
# gerado, com trafego real passando pelo nftables do kernel.
set -Eeuo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
[[ $EUID -eq 0 ]] || { echo "Rode como root: sudo -E $0" >&2; exit 2; }
for c in ip nft wg wg-quick python3 timeout; do
  command -v "$c" >/dev/null || { echo "Falta o comando: $c" >&2; exit 2; }
done

GW=wgmt-gw CLI=wgmt-cli NET=wgmt-net
WG_DIR=$(mktemp -d)
SHIM=$(mktemp -d)
export WG_DIR
REAL_WG=$(command -v wg)
cat >"$SHIM/wg" <<EOF
#!/bin/sh
case "\$1" in
  syncconf) cat "\$3" >/dev/null 2>&1; exit 0 ;;
  show) exit 0 ;;
esac
exec "$REAL_WG" "\$@"
EOF
chmod +x "$SHIM/wg"
S=./wg-server-manager.sh
FW="$WG_DIR/wgm/wgt/fw.nft"
FALHAS=0

LISTENER=''
cleanup() {
  local ns
  if [[ -n $LISTENER ]]; then kill "$LISTENER" 2>/dev/null || true; fi
  for ns in "$GW" "$CLI" "$NET"; do ip netns del "$ns" 2>/dev/null || true; done
  rm -rf "$WG_DIR" "$SHIM"
}
trap cleanup EXIT

gw() { ip netns exec "$GW" "$@"; }

# Roda o wg-server-manager no gateway; a saida so aparece se o comando falhar.
tool() {
  local out
  if ! out=$(gw env PATH="$SHIM:$PATH" "$S" "$@" 2>&1); then
    printf '  ERRO ao rodar: %s %s\n%s\n' "$S" "$*" "$out" >&2
    return 1
  fi
}

# alcanca IP -> 0 se o cliente consegue abrir conexao TCP (descarte vira timeout)
alcanca() { ip netns exec "$CLI" timeout 2 bash -c ": </dev/tcp/$1/9000" 2>/dev/null; }

espera() {  # espera ok|bloqueado IP descricao
  local esperado=$1 ip=$2 desc=$3 got=bloqueado
  if alcanca "$ip"; then got=ok; fi
  if [[ $got == "$esperado" ]]; then
    printf '  PASSOU  %-34s %s (%s)\n' "$desc" "$ip" "$got"
  else
    printf '  FALHOU  %-34s %s (esperado %s, deu %s)\n' "$desc" "$ip" "$esperado" "$got"
    FALHAS=$((FALHAS + 1))
  fi
}

carrega_fw() { gw nft -f "$FW"; }

# ---------------------------------------------------------------- cenario ----
for ns in "$GW" "$CLI" "$NET"; do ip netns del "$ns" 2>/dev/null || true; ip netns add "$ns"; done
ip link add wgt netns "$GW" type veth peer name c0 netns "$CLI"
ip link add wan0 netns "$GW" type veth peer name n0 netns "$NET"
for ns in "$GW" "$CLI" "$NET"; do ip -n "$ns" link set lo up; done

ip -n "$GW" addr add 10.70.0.1/24 dev wgt;  ip -n "$GW" link set wgt up
ip -n "$GW" addr add 192.0.2.1/24 dev wan0; ip -n "$GW" link set wan0 up
ip -n "$CLI" addr add 10.70.0.2/24 dev c0;  ip -n "$CLI" link set c0 up
ip -n "$CLI" route add default via 10.70.0.1
ip -n "$NET" addr add 192.0.2.2/24 dev n0;  ip -n "$NET" link set n0 up
ip -n "$NET" route add default via 192.0.2.1

PUBLICO=203.0.113.10 PRIV_A=10.200.0.10 PRIV_B=192.168.55.10 PRIV_C=172.20.1.10 META=169.254.169.254 DECLARADO=10.60.0.10
for a in $PUBLICO $PRIV_A $PRIV_B $PRIV_C $META $DECLARADO; do
  ip -n "$NET" addr add "$a/32" dev lo
  ip -n "$GW" route add "$a/32" via 192.0.2.2
done
gw sysctl -qw net.ipv4.ip_forward=1

# Servidor TCP na "internet": aceita conexao em qualquer um dos IPs acima, porta 9000.
ip netns exec "$NET" python3 -c '
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 9000)); s.listen(64)
while True:
    c, _ = s.accept(); c.close()
' &
LISTENER=$!
for _ in $(seq 1 20); do
  if ip netns exec "$NET" timeout 1 bash -c ": </dev/tcp/$PUBLICO/9000" 2>/dev/null; then break; fi
  sleep 0.25
done

echo "== init com bloqueio (padrao), NAT em wan0 e rede declarada 10.60.0.0/24"
tool -i wgt init -a 10.71.0.1/24 -p 51871 -e vpn.exemplo.com.br -n wan0 -d 1.1.1.1 -l 10.60.0.0/24
gw nft -c -f "$FW"
carrega_fw

echo "== bloqueio ligado"
espera ok        "$PUBLICO"   "internet publica (com NAT)"
espera ok        "$DECLARADO" "rede privada declarada (-l)"
espera bloqueado "$PRIV_A"    "10.0.0.0/8 nao declarado"
espera bloqueado "$PRIV_B"    "192.168.0.0/16 nao declarado"
espera bloqueado "$PRIV_C"    "172.16.0.0/12 nao declarado"
espera bloqueado "$META"      "link-local / metadata"

drops=$(gw nft list table inet wgm_wgt | sed -n 's/.*counter packets \([0-9]*\) .*bloqueio de destinos privados.*/\1/p')
if [[ ${drops:-0} -ge 4 ]]; then
  echo "  PASSOU  contador do drop subiu ($drops pacotes)"
else
  echo "  FALHOU  contador do drop deveria ter ao menos 4 pacotes (tem ${drops:-0})"; FALHAS=$((FALHAS + 1))
fi

echo "== peer site com LAN declarada passa a ser liberado"
tool -i wgt peer add SITE-A -t site -L 192.168.55.0/24
carrega_fw
espera ok        "$PRIV_B"    "LAN do peer site (-L)"
espera bloqueado "$PRIV_A"    "outro privado continua barrado"

echo "== peer del tira a liberacao"
tool -i wgt peer del SITE-A -y
carrega_fw
espera bloqueado "$PRIV_B"    "LAN do peer removido"

echo "== bloqueio desligado (--block-private no)"
tool -i wgt server set --block-private no
carrega_fw
espera ok        "$PUBLICO"   "internet publica"
espera ok        "$PRIV_A"    "10.0.0.0/8 sem bloqueio"
espera ok        "$META"      "link-local sem bloqueio"

echo "== bloqueio ligado de novo"
tool -i wgt server set --block-private yes
carrega_fw
espera bloqueado "$PRIV_A"    "10.0.0.0/8 de volta barrado"
espera ok        "$PUBLICO"   "internet publica"

echo
if ((FALHAS)); then echo "RESULTADO: $FALHAS falha(s)"; exit 1; fi
echo "RESULTADO: tudo certo"
