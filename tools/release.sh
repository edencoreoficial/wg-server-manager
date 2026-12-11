#!/usr/bin/env bash
# =============================================================================
#  tools/release.sh
#  Monta, assina e publica uma release do wg-server-manager.
#  Roda na maquina de quem publica (Linux ou Git Bash no Windows), NUNCA no CI:
#  a chave privada minisign nao pode ir para o GitHub.
#
#  Seguranca por Design
#  - A assinatura cobre o SHA256SUMS; o comentario assinado leva a tag, entao uma
#    assinatura de uma versao nao serve para outra.
#  - Recusa publicar se a versao do script, o CHANGELOG e a tag nao baterem, se a
#    arvore tiver mudanca nao commitada ou se a chave publica nao estiver embutida.
#  - A chave privada fica protegida por senha (minisign -G pede uma).
#
#  Uso:  tools/release.sh v1.5.0 [caminho/da/chave.key]
#  Requisitos: git, minisign, sha256sum, gh (GitHub CLI autenticado na conta do repo)
# =============================================================================
set -euo pipefail

TAG=${1:-}
KEY=${2:-$HOME/.minisign/wgm-release.key}
ROOT=$(git rev-parse --show-toplevel)
DIST="$ROOT/dist/$TAG"

die() { printf '[erro] %s\n' "$*" >&2; exit 1; }
ok()  { printf '[ok] %s\n' "$*"; }

[[ $TAG =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "Uso: $0 vX.Y.Z [chave.key]"
VER=${TAG#v}
for c in git minisign sha256sum gh; do command -v "$c" >/dev/null || die "Falta: $c"; done
[[ -f $KEY ]] || die "Chave privada nao encontrada: $KEY"
cd "$ROOT"

[[ -z $(git status --porcelain) ]] || die "Arvore com mudanca nao commitada."
grep -qx "readonly VERSION=\"$VER\"" wg-server-manager.sh || die "VERSION no script nao e $VER."
grep -q "^## \[$VER\]" CHANGELOG.md || die "CHANGELOG sem a secao [$VER]."
PUB=$(sed -n 's/^readonly UPDATE_PUBKEY_DEFAULT="\(.*\)".*/\1/p' wg-server-manager.sh)
[[ -n $PUB ]] || die "UPDATE_PUBKEY_DEFAULT vazio no script: as instalacoes nao conseguiriam verificar a release."
git rev-parse -q --verify "refs/tags/$TAG" >/dev/null && die "Tag $TAG ja existe."
bash -n wg-server-manager.sh
command -v shellcheck >/dev/null && shellcheck -S warning wg-server-manager.sh

rm -rf "$DIST"; mkdir -p "$DIST"
# Publica o que esta commitado (git show), e nao a arvore de trabalho: no Windows o checkout pode
# ter convertido o final de linha para CRLF e o script quebraria no Linux.
git show HEAD:wg-server-manager.sh > "$DIST/wg-server-manager.sh"
git show HEAD:panel/wgm-panel.py > "$DIST/wgm-panel.py"
for f in wg-server-manager.sh wgm-panel.py; do
  ! grep -q $'\r' "$DIST/$f" || die "$f commitado tem final de linha CRLF."
done
# --text: "hash  arquivo" (dois espacos). O sha256sum do Windows usa "hash *arquivo" por padrao,
# e o cliente (update) exige o formato com dois espacos. O tr tira CR de um Git Bash que o gere.
(cd "$DIST" && sha256sum --text wg-server-manager.sh wgm-panel.py | tr -d '\r' > SHA256SUMS)
for f in wg-server-manager.sh wgm-panel.py; do
  grep -Eq "^[0-9a-f]{64}  $f\$" "$DIST/SHA256SUMS" || die "SHA256SUMS fora do formato que o update exige ($f)."
done
(cd "$DIST" && sha256sum --check --strict --quiet SHA256SUMS) || die "SHA256SUMS nao confere com os arquivos."
minisign -S -s "$KEY" -m "$DIST/SHA256SUMS" -x "$DIST/SHA256SUMS.minisig" -t "wg-server-manager $TAG"
# Confere com a chave publica embutida no script, a mesma que as instalacoes usam
minisign -V -P "$PUB" -m "$DIST/SHA256SUMS" -x "$DIST/SHA256SUMS.minisig" >/dev/null \
  || die "A assinatura nao confere com UPDATE_PUBKEY_DEFAULT: chave privada errada?"
ok "Assinado e conferido com a chave publica do script."

git tag -a "$TAG" -m "wg-server-manager $TAG"
git push origin "$TAG"
NOTES=$(awk -v v="$VER" '$0 ~ "^## \\[" v "\\]" {f=1; next} /^## \[/ {f=0} f' CHANGELOG.md)
gh release create "$TAG" --title "wg-server-manager $TAG" --notes "$NOTES" \
  "$DIST/wg-server-manager.sh" "$DIST/wgm-panel.py" "$DIST/SHA256SUMS" "$DIST/SHA256SUMS.minisig"
ok "Release $TAG publicada. Os servidores ja podem atualizar pelo painel ou com: wg-server-manager update"
