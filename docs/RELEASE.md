# Como publicar uma release

As instalações só aceitam atualização assinada com a chave minisign da EdenCore. Este roteiro é para quem publica.

## Uma vez: criar a chave de assinatura

Na sua máquina (Linux ou Windows com Git Bash), **nunca** no servidor e nunca no CI:

```bash
mkdir -p ~/.minisign && chmod 700 ~/.minisign
minisign -G -p ~/.minisign/wgm-release.pub -s ~/.minisign/wgm-release.key   # pede uma senha forte
sed -n 2p ~/.minisign/wgm-release.pub                                        # chave pública (uma linha)
```

No Windows, instale o minisign com `winget install jedisct1.minisign` ou `scoop install minisign`.

Copie a linha da chave pública para o início do `wg-server-manager.sh`:

```bash
readonly UPDATE_PUBKEY_DEFAULT="RWQ...sua-chave-publica..."
```

Commit e PR normais (`chore: chave publica de release`). A partir da versão que traz essa linha, as instalações passam a verificar as releases.

Guarde a chave privada `wgm-release.key` e a senha em dois lugares seguros e separados (ex.: cofre de senhas e mídia offline). O `.gitignore` já bloqueia `*.key`.

| Situação | Consequência | Ação |
|---|---|---|
| Perdeu a chave privada | Não consegue mais publicar atualização aceita | Nova chave, nova versão com a nova `UPDATE_PUBKEY_DEFAULT` e atualização manual em cada servidor |
| Chave privada vazou | Quem tem a chave publica atualização aceita | Mesma ação acima, com urgência, e aviso no SECURITY.md |

## A cada versão

1. Merge do PR com o código, a `VERSION` nova no script e a seção nova no `CHANGELOG.md`.
2. Teste em VM de lab (checklist do projeto) com a versão do `main`.
3. Na sua máquina, com o `main` atualizado e sem alteração pendente:

```bash
git checkout main && git pull
tools/release.sh v1.5.0
```

O script recusa publicar se a tag, a `VERSION` e o `CHANGELOG` não baterem, se houver alteração não commitada ou se a chave pública não estiver no script. Depois ele:

1. gera `dist/vX.Y.Z/` com o script, o painel e o `SHA256SUMS`;
2. assina o `SHA256SUMS` com o comentário `wg-server-manager vX.Y.Z` (pede a senha da chave);
3. confere a assinatura com a chave pública do próprio script;
4. cria e envia a tag e publica a release no GitHub com os quatro arquivos (`gh` autenticado na conta `edencoreoficial`).

## Conferir uma release publicada

```bash
minisign -V -P "$(sed -n 's/^readonly UPDATE_PUBKEY_DEFAULT="\(.*\)".*/\1/p' wg-server-manager.sh)" \
  -m SHA256SUMS -x SHA256SUMS.minisig
sha256sum -c SHA256SUMS
```
