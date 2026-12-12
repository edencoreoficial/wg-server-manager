# Changelog

Formato baseado em [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/). Versionamento [SemVer](https://semver.org/lang/pt-BR/).

## [1.6.0] - 2026-12-11

### Adicionado
- `--block-private yes|no` em `init` e `server set`: descarta o que entra pelo túnel e vai para redes privadas (10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16), exceto o que o administrador declarou: rede do túnel, `-l` do servidor, `-L` dos peers `site` e DNS privado entregue aos peers. O `169.254.0.0/16` cobre o serviço de metadata de provedores cloud. A regra fica no `fw.nft` da própria interface e volta sozinha no boot.
- `server set -n` e `init -n` avisam quando o NAT está ligado sem o bloqueio (um peer `full` alcançaria as redes privadas visíveis a partir do host).
- `status` mostra o estado do bloqueio e o `json` ganha `server.block_private`.
- Painel 1.2.0: seletor "Bloquear destinos privados" ao criar e ao editar o servidor, e cartão com o valor atual. O POST só envia a opção se o campo veio no formulário, então uma página antiga em cache não muda o estado sem querer.
- `tests/test_bloqueio_privados.sh` (roda no CI): cliente, gateway com o script de verdade e uma "internet" em namespaces de rede, com tráfego real pelo nftables do kernel. Confere internet liberada, rede declarada liberada, 10/8, 172.16/12, 192.168/16 e 169.254/16 barrados, liberação e remoção por `peer add/del`, e liga/desliga por `server set`.
- `tests/test_painel_servidor.py` (roda no CI): campo, valores e argumentos enviados pelos dois formulários do painel.

### Alterado
- **Servidor novo nasce com o bloqueio ligado** (`--block-private no` desliga). Servidores criados antes da 1.6.0 não mudam de comportamento ao atualizar: sem a chave no estado, vale `no`.
- As ações de peer (`peer add`, `peer allowed`, `peer del`) passam a regerar o firewall, porque as LANs dos peers entram na lista de destinos declarados.

### Documentação
- README: seção "Saída de internet pela VPN" e dois casos em Solução de problemas (handshake ok sem tráfego por firewall do host, e adaptador do Windows sem IPv4).

## [1.5.2] - 2026-12-11

### Corrigido
- Painel 1.1.2, tela **Sistema**: depois da 1.1.1 sumiram a linha "Versao instalada" e o resultado da ultima atualizacao, porque a leitura de `update --state` sobrescrevia a de `update --status`. Corrigido, e a tela agora tem um cartao com a versao do `wg-server-manager` (a do painel ja aparecia).

### Adicionado
- `tests/test_painel_sistema.py` (roda no CI): confere o HTML da tela Sistema com respostas fixas, para essa regressao nao voltar.

## [1.5.1] - 2026-12-11

### Corrigido
- `update`: a mensagem de erro da consulta à release agora diz o motivo: "Nenhuma release publicada" (404), "O GitHub recusou a consulta" (403/429, limite da API) ou "Sem acesso a api.github.com" (rede, DNS, firewall). Antes era sempre "Nao consegui consultar a ultima release".
- `update` (instalar): a tentativa que falha ao consultar a release passa a ser registrada em `update --status`, em vez de só aparecer como unit `failed` no systemd.
- `tools/release.sh`: o `SHA256SUMS` gerado no Windows (Git Bash) saía como `hash *arquivo`, formato que o `update` recusa ("SHA256SUMS sem wg-server-manager.sh"). Agora usa `sha256sum --text` (dois espaços), tira CR, confere o formato antes de assinar e publica o que está commitado (`git show`), não a árvore de trabalho, que no Windows pode estar com CRLF. Adicionado `.gitattributes` com `eol=lf`.
- Painel 1.1.1, tela **Sistema**: o cartão "Serviço de atualização: inactive" confundia, porque a unit é oneshot e só roda durante a atualização. Foi trocado por "Atualização", com o estado em linguagem clara (nenhuma em andamento, em andamento, concluída, falhou, interrompida), igual ao do terminal.

### Adicionado
- `update --state`: imprime uma palavra (`nenhuma`, `ok`, `erro` ou `andamento`); usado pelo painel.

## [1.5.0] - 2026-12-11

### Adicionado
- `backup [list]`: backup completo em `/etc/wireguard/wgm-backups/` (600) com estado e configs de todas as interfaces, `99-wgm.conf`, o script, o painel, a config do painel e as units. Mantém os 10 mais recentes (`WGM_BACKUP_KEEP`).
- `update [--check | --status] [--version vX.Y.Z] [--allow-downgrade] [-y]`: instala a última release publicada. Confere assinatura minisign (chave pública embutida no script) e a versão no comentário assinado, confere SHA256 e sintaxe, faz backup, troca atômica com `.prev` e rollback automático.
- `panel/wgm-update.service`: unit oneshot que executa o `update` fora do sandbox do painel.
- Painel 1.1.0: tela **Sistema** com versão, status da última atualização, "Verificar atualização", "Atualizar agora" (com confirmação) e "Fazer backup agora". Auditoria `backup`, `update_check`, `update_start`.
- `tools/release.sh`: monta, assina e publica a release na máquina de quem publica.
- `install` passa a instalar `curl` e `minisign`.
- Menu: `b` (backup) e `u` (atualizar).

### Segurança
- Só release com tag é instalada; commit do `main` nunca.
- Downgrade recusado sem `--allow-downgrade`, para que uma release antiga e vulnerável não seja reinstalada por engano ou por manipulação da "última release".
- Backup com chaves privadas não é servido pelo painel.

## [1.4.0] - 2026-12-11

### Adicionado
- `server del [-y]`: remove o servidor (túnel) e todos os peers. Sem `-y`, pede o nome da interface como confirmação. Antes de apagar, grava backup completo em `/etc/wireguard/wgm-removidos/<iface>-<data>.tar.gz` (600), derruba e desabilita o `wg-quick@<iface>`, garante a remoção da tabela `wgm_<iface>`, apaga as chaves com `shred` e libera a porta UDP.
- Menu: opção 11, "Remover servidor (túnel)".
- Painel: seção "Remover servidor" na tela Servidor, com confirmação digitando o nome da interface e auditoria `server_del`.

### Segurança
- O backup fica dentro de `/etc/wireguard` (pasta 700) porque o painel roda com `ProtectSystem=strict` e `ProtectHome=yes`. Ele contém chaves privadas: apague quando não precisar mais.
- O firewall do host continua intocado: regras criadas à mão para a porta e a interface removidas são apontadas, não apagadas.

## [1.3.2] - 2026-12-11

### Corrigido
- Porta com zero à esquerda (`-p 01820`) era gravada como texto e escapava da checagem de porta repetida entre interfaces (`01820` diferente de `1820`). Agora a porta é normalizada antes de gravar.
- `init` aceitava porta UDP já usada por outro processo do host (WireGuard criado fora do script, OpenVPN, DNS). Agora recusa e mostra o comando `ss` para identificar quem usa.
- Checagem do firewall do host dava a porta como liberada por engano: com nftables, a porta `5182` casava com regra de `51820`; com iptables, regra TCP na mesma porta contava como liberação UDP.
- Checagem do iptables passa a reconhecer `-m multiport --dports`.

### Adicionado
- Aviso quando a porta do endpoint (`-e host:porta`) difere da porta de escuta, caso que só funciona com redirecionamento na borda.

### CI
- Testes de recusa usavam `! comando`, que o `set -e` ignora: uma recusa que deixasse de acontecer não derrubava o job. Trocado por função `deve_falhar`.
- Novos testes de porta: 0, 65536, zero à esquerda e porta ocupada.

## [1.3.1] - 2026-11-07

### Corrigido
- Checagem de firewall gerava alerta falso de forward em host com Docker: a tabela `ip filter` do iptables-nft era lida como nftables nativo quando não usava extensões xt.
- Com a chain `DOCKER-USER` já gerenciada por regras próprias, o script sugeria `ACCEPT` geral, que passaria por cima dessas regras. Agora só informa.

## [1.3.0] - 2026-11-07

### Adicionado
- Checagem de conflito entre interfaces: porta UDP repetida, rede de túnel sobreposta e LAN de peer repetida em outra interface são recusadas.

### Corrigido
- `init` recusado não deixa mais pasta de estado vazia para trás.

## [1.2.0] - 2026-11-07

### Alterado
- Checagem de firewall do host passa a conferir se a porta e o forward já estão liberados antes de alertar.
- Suporte a nftables nativo com o comando exato para a tabela e a chain do host.
- Forward só é cobrado quando há rede para rotear.

## [1.1.1] - 2026-11-07

### Corrigido
- `install` falhava em todas as distros: o `/etc/os-release` era carregado com `source` e colidia com a variável `VERSION` somente leitura. Agora é lido sem execução.

## [1.1.0] - 2026-11-07

### Adicionado
- Painel web `wgm-panel`, sob demanda via socket do systemd.
- Comando `json` com o estado sem chaves privadas.

## [1.0.0] - 2026-11-07

### Adicionado
- Versão inicial: servidor, peers, allowed address dos dois lados, PresharedKey, exportação em `.conf`, QR code e RouterOS v7, aplicação sem derrubar o túnel.

[1.3.1]: https://github.com/edencoreoficial/wg-server-manager/compare/v1.3.0...v1.3.1
[1.3.0]: https://github.com/edencoreoficial/wg-server-manager/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/edencoreoficial/wg-server-manager/compare/v1.1.1...v1.2.0
[1.1.1]: https://github.com/edencoreoficial/wg-server-manager/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/edencoreoficial/wg-server-manager/releases/tag/v1.1.0
