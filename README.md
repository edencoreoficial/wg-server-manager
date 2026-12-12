# wg-server-manager

Gerador de servidor e peers WireGuard para Linux com systemd. Um único script Bash cria o servidor, gera cada peer com IP livre, cuida do allowed address dos dois lados, aplica mudanças sem derrubar quem está conectado e exporta a config do peer em `.conf`, QR code ou script MikroTik RouterOS v7.

- Testado em Debian (bash 5, wireguard-tools, nftables).
- Suporta também Ubuntu, RHEL, Rocky, Alma, Fedora, Arch e openSUSE.
- Somente IPv4 nesta versão.
- Versão atual: **1.5.0** (veja o [CHANGELOG](CHANGELOG.md)).

## Sumário

- [Requisitos](#requisitos)
- [Instalação](#instalação)
- [Uso rápido](#uso-rápido)
- [Portas](#portas)
- [Allowed address: os dois lados](#allowed-address-os-dois-lados)
- [Várias interfaces](#várias-interfaces)
- [Referência de comandos](#referência-de-comandos)
- [Firewall](#firewall)
- [Saída de internet pela VPN](#saída-de-internet-pela-vpn)
- [Arquivos, backup e restauração](#arquivos-backup-e-restauração)
- [Atualização](#atualização)
- [Painel web](#painel-web)
- [Segurança por design](#segurança-por-design)
- [Testes antes de produção](#testes-antes-de-produção)
- [Solução de problemas](#solução-de-problemas)
- [Limitações](#limitações)

## Requisitos

| Item | Detalhe |
|---|---|
| Sistema | Linux com systemd (sem systemd funciona, mas o boot fica por sua conta) |
| Kernel | 5.6 ou superior já traz o módulo `wireguard` |
| Pacotes | `wireguard-tools`, `nftables`, `iproute2` (inclui `ip` e `ss`), `util-linux` (inclui `flock`) |
| Opcional | `qrencode`, para exportar QR code; `curl` e `minisign`, para o `update` |
| Privilégio | root em todos os comandos, exceto `help` e `version` |
| Rede | Uma porta UDP alcançável da internet (veja [Portas](#portas)) |

## Instalação

```bash
curl -fsSLO https://raw.githubusercontent.com/edencoreoficial/wg-server-manager/main/wg-server-manager.sh
sudo install -m 750 wg-server-manager.sh /usr/local/sbin/wg-server-manager
sudo wg-server-manager install      # instala as dependências conforme a distro
wg-server-manager version
```

O `install -m 750` deixa o script executável só para root e para o grupo dono do arquivo. A partir da 1.5.0, atualize com `wg-server-manager update` (veja [Atualização](#atualização)); o estado em `/etc/wireguard/wgm/` continua válido entre versões.

## Uso rápido

Sem argumentos, abre o menu interativo:

```bash
sudo wg-server-manager
```

Por comando (bom para automação e Ansible):

```bash
# 1. Servidor: rede do túnel, porta UDP, endpoint público e rede atrás do servidor
sudo wg-server-manager init -a 10.99.0.1/24 -p 51820 -e vpn.exemplo.com.br -l 172.16.10.0/24

# 2. Filial com MikroTik e LAN atrás (site-to-site)
sudo wg-server-manager peer add FILIAL-SC -t site -L 10.30.0.0/24
sudo wg-server-manager peer show FILIAL-SC --mikrotik

# 3. Notebook que só acessa a rede da empresa
sudo wg-server-manager peer add NOTE-DANIEL
sudo wg-server-manager peer show NOTE-DANIEL --qr

# 4. Depois de entregar a config, apague a chave privada do servidor
sudo wg-server-manager peer wipe-key NOTE-DANIEL

# 5. Confira serviço, peers e firewall do host
sudo wg-server-manager status
```

Se `-e` for omitido, o script usa o IP de saída do host e avisa. Atrás de NAT esse IP é privado: troque pelo IP público ou DDNS com `server set -e`.

## Portas

O script não abre nenhuma porta TCP. Cada interface WireGuard escuta em **uma porta UDP**, e o painel web opcional usa uma porta TCP só em loopback.

| Porta | Protocolo | Quem escuta | Exposição | Onde define |
|---|---|---|---|---|
| `51820` (padrão) | UDP | Kernel (WireGuard), uma porta por interface | Internet: precisa estar liberada | `init -p` |
| `8751` | TCP | systemd, socket do painel em `127.0.0.1` | Nenhuma por padrão | `ListenStream` em `panel/wgm-panel.socket` |
| A do seu SSH | TCP | `sshd` já existente | Já existente | Usada só no acesso ao painel por túnel SSH |
| `443` | TCP | nginx já existente | Já existente | Só na opção de publicar o painel pelo nginx |

O peer não precisa de porta aberta: ele sai por uma porta efêmera e o servidor responde pelo mesmo caminho. Por isso um peer `site` atrás de CGNAT funciona, desde que tenha `PersistentKeepalive` (o padrão é 25 s) para manter o mapeamento NAT aberto.

### Como a porta é validada

| Regra | Resultado |
|---|---|
| Só dígitos, de 1 a 65535 | `-p 0`, `-p 65536` e `-p abc` são recusados |
| Zero à esquerda | `-p 01820` é gravado como `1820` |
| Porta de outra interface do script | Recusada, com o nome da interface que já usa |
| Porta já ocupada no host (outro WireGuard, OpenVPN, DNS, qualquer socket UDP) | Recusada, com o comando `ss` para ver quem usa |
| `-e host:porta` com porta diferente de `-p` | Aceito com aviso: só funciona se a borda redireciona a porta pública para a de escuta |
| Mudar a porta depois do `init` | Não suportado nesta versão (veja [Limitações](#limitações)) |

Exemplo de redirecionamento na borda: o provedor só deixa passar `443/udp`, o roteador de borda faz DNAT de `443/udp` para `51820/udp` no servidor:

```bash
sudo wg-server-manager init -a 10.99.0.1/24 -p 51820 -e vpn.exemplo.com.br:443
# [!] Endpoint usa a porta 443/udp e o servidor escuta em 51820/udp. ...
```

Os peers recebem `Endpoint = vpn.exemplo.com.br:443` e o servidor continua escutando em `51820`.

### Escolha da porta

- Use porta alta (acima de 1024) e diferente de serviços UDP conhecidos do host: `53` (DNS), `123` (NTP), `443` (HTTP/3 do nginx), `500` e `4500` (IPsec), `1194` (OpenVPN).
- O WireGuard não responde a pacote sem chave válida, então a porta não aparece em varredura comum. Porta não padrão reduz ruído de scanner, mas a proteção real é a chave.
- Em várias interfaces, reserve uma faixa (ex.: `51820` a `51829`) e documente qual túnel usa cada porta.

### Como conferir a porta

```bash
# No servidor: o socket aparece sem processo, porque quem escuta é o kernel
ss -Hlun 'sport = :51820'
wg show wg0 listen-port

# No servidor, enquanto o peer tenta conectar: os pacotes estão chegando?
tcpdump -ni any udp port 51820
```

Teste com `nc` ou `nmap` de fora não serve: sem chave válida o WireGuard não responde, e a porta parece fechada mesmo liberada. O teste real é o handshake de um peer (`wg-server-manager peer list`).

## Allowed address: os dois lados

O WireGuard usa `AllowedIPs` como tabela de roteamento e como filtro de origem ao mesmo tempo. Pense numa portaria: a lista diz quem pode entrar por aquele portão e para onde mandar a correspondência daquele endereço. O script separa os dois lados:

| Opção | Onde vale | Significa | Exemplo |
|---|---|---|---|
| `-L` | No **servidor** | Redes que ficam atrás do peer. O servidor cria a rota e aceita tráfego vindo delas. | LAN da filial `10.30.0.0/24` |
| `-A` | No **peer** | O que o peer manda pelo túnel. | `auto` = rede do túnel + redes do servidor; `full` = tudo (`0.0.0.0/0`) |

O IP do peer no túnel (`/32`) entra sozinho no lado do servidor. Para alterar depois, sem derrubar ninguém:

```bash
sudo wg-server-manager peer allowed FILIAL-SC -L 10.30.0.0/24,10.31.0.0/24
sudo wg-server-manager peer allowed NOTE-DANIEL -A full
sudo wg-server-manager peer allowed FILIAL-SC -L none      # remove as LANs
```

Mudou `-A` ou `-I`? Reexporte a config do peer com `peer show`, porque esses valores ficam no arquivo do peer.

## Várias interfaces

Uma interface por tipo de túnel, cada uma com rede e porta próprias. Use `-i` antes do comando:

```bash
sudo wg-server-manager -i wg-vpn   init -a 10.255.200.1/24 -p 51820 -e vpn.exemplo.com.br
sudo wg-server-manager -i wg-infra init -a 10.255.201.1/24 -p 51821 -e vpn.exemplo.com.br
sudo wg-server-manager -i wg-infra peer add CLIENTE-FW -t site -L 10.30.0.0/24
```

O script recusa porta UDP repetida entre interfaces e qualquer sobreposição entre redes de túnel e LANs de peers de interfaces diferentes, porque as rotas do host colidiriam. A mesma rede atrás do servidor pode aparecer em mais de um túnel. Sem `-i`, vale `wg0` (ou a variável `WGM_IFACE`).

## Referência de comandos

| Comando | Faz |
|---|---|
| `install` | Instala as dependências conforme a distro |
| `init [-a] [-p] [-e] [-d] [-l] [-n] [--no-isolate] [--block-private yes\|no] [-m] [-k]` | Cria o servidor, sobe `wg-quick@<iface>` e habilita no boot |
| `peer add NOME [-t client\|site] [-I ip] [-L redes] [-A auto\|full\|redes] [-k s] [--pubkey CHAVE] [--no-psk]` | Cria peer com chaves, PSK e IP livre |
| `peer allowed NOME [-I] [-L] [-A]` | Altera IP e allowed address |
| `peer show NOME [--qr \| --mikrotik \| -o arquivo]` | Exporta a config do peer |
| `peer list` | Peers com LANs, último handshake e tráfego |
| `peer wipe-key NOME` | Apaga (shred) a chave privada do peer no servidor |
| `peer del NOME [-y]` | Remove peer, chaves e rotas |
| `server set [-e] [-d] [-l] [-n] [--isolate yes\|no] [--block-private yes\|no] [-k]` | Altera endpoint, DNS, redes, NAT, isolamento, bloqueio de privados e keepalive |
| `server del [-y]` | Remove o servidor (túnel) e todos os peers, com backup antes |
| `backup [list]` | Backup completo (estado, script, painel) em `/etc/wireguard/wgm-backups/` |
| `update [--check \| --status] [--version vX.Y.Z] [-y]` | Instala a release assinada, com backup antes e rollback se falhar |
| `apply` | Regera e reaplica tudo a partir do estado |
| `status` | Resumo, `wg show` e checagem do firewall do host |
| `json` | Estado em JSON (sem chaves privadas), usado pelo painel web |
| `version` | Versão do script |

Opções do `init`:

| Opção | Significa | Padrão |
|---|---|---|
| `-a` | IP/máscara do servidor no túnel | `10.99.0.1/24` |
| `-p` | Porta UDP de escuta | `51820` |
| `-e` | Endpoint público: IP ou DDNS, com `:porta` opcional | IP de saída do host |
| `-d` | DNS entregue aos peers `client` | nenhum |
| `-l` | Redes atrás do servidor, separadas por vírgula | nenhuma |
| `-n` | Interface de saída para NAT de internet | `none` |
| `--no-isolate` | Permite peer falar com peer | isolamento ligado |
| `--block-private` | `yes` descarta destinos privados que você não declarou (veja [Saída de internet pela VPN](#saída-de-internet-pela-vpn)) | `yes` |
| `-m` | MTU (1280 a 1500) | `1420` |
| `-k` | Keepalive padrão dos peers, em segundos | `25` |

## Firewall

O script cria só a tabela `inet wgm_<iface>`, carregada no `PostUp` e removida no `PostDown` da interface, com:

- descarte de pacote `invalid` vindo do túnel;
- isolamento entre peers (padrão ligado; desligue com `--isolate no` se filiais precisarem se falar pelo hub);
- masquerade de saída só se você definir `-n <iface>`;
- bloqueio de destinos privados não declarados (padrão ligado em servidor novo; `--block-private no` desliga).

Ele **não altera o firewall do host**. No `init` e no `status` confere se a porta UDP e o forward da interface já estão liberados e só avisa o que falta, com o comando pronto. O forward só é cobrado quando há rede para rotear: redes atrás do servidor, LAN de peer, NAT ou isolamento desligado. Quando está tudo certo, aparece `[ok] Firewall do host: ...`.

Comandos equivalentes para `wg0` na porta `51820`:

**ufw**

```bash
ufw allow 51820/udp
ufw route allow in on wg0
```

**firewalld**

```bash
firewall-cmd --permanent --add-port=51820/udp
firewall-cmd --permanent --zone=trusted --add-interface=wg0
firewall-cmd --reload
```

**nftables nativo** (troque `inet filter input` e `forward` pelos nomes reais da sua tabela, que o `status` mostra):

```bash
nft add rule inet filter input udp dport 51820 accept
nft add rule inet filter forward iifname "wg0" accept
nft add rule inet filter forward oifname "wg0" ct state established,related accept
```

**iptables com `FORWARD DROP`** (típico com Docker, sem ufw):

```bash
iptables -I DOCKER-USER -i wg0 -j ACCEPT
iptables -I DOCKER-USER -o wg0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
```

Cuidados:

- Com nftables nativo, grave as regras também no arquivo que carrega a tabela (ex.: `/etc/nftables.conf`). Se a chain termina com `drop` explícito, as regras novas precisam ficar antes dele.
- Em host com Docker ou ufw, esse arquivo não pode ter `flush ruleset`, e o serviço `nftables` não deve ser parado com `systemctl stop`: os dois apagam as regras do Docker e do ufw.
- Se a `DOCKER-USER` já tem regras próprias, o script não sugere `ACCEPT` geral, que passaria por cima delas. Inclua nela só o que deve passar entre o túnel e os containers.
- Libere também a porta UDP no firewall do provedor (security group, painel da VPS) e encaminhe no roteador de borda, se houver.
- Peers acessando serviços do próprio servidor pelo túnel (ping no IP do túnel, SSH, agentes de monitoramento) precisam de regra de entrada na interface, por porta, quando o input do host é `drop`.

## Saída de internet pela VPN

Use quando o cliente deve navegar pelo IP do servidor (por exemplo, uma VPS na nuvem como saída segura em rede pública, com o IP dela liberado nos clientes). Três decisões, todas no script:

```bash
wg-server-manager -i wg-acesso server set -n eth0
wg-server-manager -i wg-acesso server set -d 1.1.1.1,9.9.9.9
wg-server-manager -i wg-acesso peer add NOTE-DANIEL -A full
```

- `-n eth0`: interface de saída para o masquerade. Veja a sua com `ip route show default`.
- `-d`: DNS público entregue ao peer. Depois de mudar, reexporte a config de cada peer (`peer show NOME`).
- `-A full`: o peer manda todo o tráfego (`0.0.0.0/0`) pelo túnel.

**O que o `--block-private` faz.** NAT sozinho não limita destino: um peer `full` alcançaria qualquer rede privada que o servidor enxergue (outros túneis, rede interna do provedor, serviço de metadata `169.254.169.254`). Com `--block-private yes` o script descarta o que entra pelo túnel e vai para `10.0.0.0/8`, `100.64.0.0/10`, `169.254.0.0/16`, `172.16.0.0/12` e `192.168.0.0/16`, **menos** o que você declarou:

| Declarado em | Fica liberado |
|---|---|
| rede do túnel (`init -a`) | peers falando entre si, se o isolamento estiver desligado |
| `-l` (redes atrás do servidor) | essas redes |
| `-L` de um peer `site` | a LAN desse site |
| `-d` com IP privado | o servidor de DNS |

Internet pública continua liberada. A regra é regerada sozinha ao incluir, alterar ou remover peer.

**Servidor já existente.** Quem atualiza para a 1.6.0 não muda de comportamento: o estado antigo não tem a opção e vale `no`. O `server set -n` avisa enquanto o NAT estiver ligado sem o bloqueio. Para ligar: `server set --block-private yes`.

**Firewall do host.** O script só gera a tabela dele e não altera o resto. Se o host tem `forward` em `drop` (Docker, ufw, nftables próprio), o tráfego do túnel para a internet precisa ser liberado lá também, com a interface de entrada e a de saída explícitas. Sem isso o handshake fecha e o cliente envia, mas nada volta (veja Solução de problemas). Um `accept` na tabela do script não anula um `drop` de outra tabela no mesmo hook.

## Arquivos, backup e restauração

```
/etc/wireguard/
├── wg0.conf                   gerado; não edite à mão
└── wgm/wg0/
    ├── server.env             parâmetros do servidor
    ├── server.key / .pub
    ├── fw.nft                 tabela nftables própria (PostUp/PostDown)
    ├── backups/               20 últimas versões do wg0.conf
    └── peers/<NOME>/
        ├── peer.env           tipo, IP, LANs, allowed do peer
        ├── public.key, psk
        └── private.key        só se gerada aqui; some com wipe-key
/etc/wireguard/wgm-removidos/  backups gravados pelo server del (contêm chaves)
/etc/wireguard/wgm-backups/    backups do comando backup e do update (contêm chaves)
/etc/sysctl.d/99-wgm.conf      liga net.ipv4.ip_forward
```

O `wg0.conf` é sempre regerado a partir do estado em `wgm/`. Edição manual é sobrescrita no próximo `peer add`, `server set` ou `apply`.

**Backup:**

```bash
sudo wg-server-manager backup         # cria /etc/wireguard/wgm-backups/wgm-<data>.tar.gz (600)
sudo wg-server-manager backup list    # lista, do mais recente para o mais antigo
```

O arquivo leva o estado e as configs de todas as interfaces, o `99-wgm.conf`, o próprio script, o painel, a config do painel (com o hash da senha) e as units. Ficam os 10 mais recentes (mude com a variável `WGM_BACKUP_KEEP`). No painel, o botão fica na tela **Sistema**. O backup **não** é oferecido para download pelo navegador porque contém todas as chaves privadas: copie por SSH e guarde cifrado.

```bash
scp root@SERVIDOR:/etc/wireguard/wgm-backups/wgm-AAAAMMDD-HHMMSS.tar.gz .
```

**Restaurar um backup no mesmo servidor:**

```bash
sudo systemctl stop wgm-panel.service 2>/dev/null || true
sudo tar -C / -xzf /etc/wireguard/wgm-backups/wgm-AAAAMMDD-HHMMSS.tar.gz
sudo systemctl daemon-reload
for i in $(ls /etc/wireguard/wgm); do sudo wg-server-manager -i "$i" apply; sudo systemctl restart "wg-quick@$i"; done
```

**Restauração em outro servidor:** instale as dependências (`wg-server-manager install`), extraia o mesmo backup com `tar -C / -xzf` e, para cada interface, rode `apply` e `systemctl enable --now wg-quick@<iface>`.

Se o IP público mudou, ajuste com `server set -e` e reexporte as configs dos peers.

### Remover um servidor (túnel)

```bash
sudo wg-server-manager -i wg0 server del       # pede para digitar o nome da interface
sudo wg-server-manager -i wg0 server del -y    # sem pergunta, para automação
```

Também está no menu (opção 11) e no painel (tela Servidor, seção "Remover servidor"). O comando:

1. grava backup completo em `/etc/wireguard/wgm-removidos/<iface>-<data>.tar.gz`, com permissão 600;
2. derruba e desabilita o `wg-quick@<iface>` e garante a remoção da tabela `wgm_<iface>`;
3. apaga as chaves com `shred`, depois a pasta de estado e o `<iface>.conf`;
4. libera a porta UDP para outro `init`.

O que ele **não** remove:

- regras que você criou no firewall do host para a porta e a interface (o script avisa quais revisar);
- o `/etc/sysctl.d/99-wgm.conf`, porque outras interfaces ou o Docker podem depender do `ip_forward`;
- o próprio backup. Ele contém chaves privadas: apague quando não precisar mais.

Para desfazer, extraia o backup e regere:

```bash
sudo tar -C /etc/wireguard -xzf /etc/wireguard/wgm-removidos/wg0-AAAAMMDD-HHMMSS.tar.gz
sudo wg-server-manager -i wg0 apply
sudo systemctl enable --now wg-quick@wg0
```

## Atualização

```bash
sudo wg-server-manager update --check     # compara a instalada com a última release
sudo wg-server-manager update             # pergunta, faz backup e instala
sudo wg-server-manager update --status    # resultado da última atualização
```

No painel: tela **Sistema**, botões "Verificar atualização" e "Atualizar agora". O cartão **Atualização** mostra o mesmo estado do `update --status`: "Nenhuma em andamento", "Em andamento", "Concluída", "Falhou na última tentativa" ou "Interrompida". O serviço `wgm-update` em si fica parado fora das atualizações (é normal, ele só roda enquanto atualiza), por isso a tela não exibe o estado dele.

O que acontece, nesta ordem:

1. Consulta a última release publicada (tag `vX.Y.Z`). Commit solto no `main` nunca é instalado.
2. Baixa o script, o painel, o `SHA256SUMS` e a assinatura `SHA256SUMS.minisig`, só por HTTPS.
3. Confere a assinatura com a chave pública **embutida no script instalado**. O comentário assinado precisa dizer exatamente `wg-server-manager vX.Y.Z`, então a assinatura de uma versão não serve para outra.
4. Confere o SHA256 dos arquivos, a sintaxe do script e do painel e a versão escrita dentro do script.
5. Faz backup completo.
6. Troca os arquivos de forma atômica, guardando a versão anterior em `wg-server-manager.prev` e `wgm-panel.py.prev`.
7. Testa a versão nova. Se ela não responder, volta a anterior sozinha.
8. Reinicia o painel, se ele estiver aberto. Os túneis não caem: o script não é carregado pelo WireGuard.

Recusas: assinatura de outra chave, assinatura de outra versão, arquivo adulterado e versão mais antiga que a instalada (para voltar de propósito, use `--version vX.Y.Z --allow-downgrade`).

**Por que assinatura e não só checksum:** o checksum fica no mesmo lugar dos arquivos, então quem invadir a conta do GitHub troca os dois. A chave privada de assinatura fica fora do GitHub, com quem publica. Sem ela, uma release adulterada é recusada em todos os servidores.

**Voltar para a versão anterior:**

```bash
sudo mv -f /usr/local/sbin/wg-server-manager.prev /usr/local/sbin/wg-server-manager
sudo mv -f /usr/local/lib/wgm-panel/wgm-panel.py.prev /usr/local/lib/wgm-panel/wgm-panel.py
```

Quem publica releases segue o [`docs/RELEASE.md`](docs/RELEASE.md).

## Painel web

Para operar sem terminal, use o painel em [`panel/`](panel/README.md): criar servidor e peers, alterar allowed address, baixar `.conf`, QR code ou script MikroTik e ver quem está online.

![Painel](docs/img/painel.png)

Sobe sob demanda pelo systemd (cerca de 25 MB só enquanto aberto), escuta em `127.0.0.1:8751` e é acessado por túnel SSH ou pelo nginx com allowlist. Toda alteração passa pelo próprio script, com as mesmas validações, backups e lock.

## Segurança por design

- Arquivos 600 e pastas 700 (`umask 077`); estado lido por parser com lista de chaves permitidas, nunca com `source`.
- Config nova validada com `wg-quick strip` antes de substituir a atual, com troca atômica e backup.
- Peers entram com `wg syncconf`: quem já está conectado não cai.
- AllowedIPs sobrepostos são recusados (no WireGuard o último peer assume a rede em silêncio), e `0.0.0.0/0` é bloqueado no lado do servidor.
- PresharedKey por peer: camada simétrica extra.
- `--pubkey`: o peer gera a própria chave e a privada nunca passa pelo servidor. Use em celular, notebook de terceiro e roteador de cliente.
- `peer wipe-key` apaga com `shred` a chave privada depois da entrega.
- NAT de saída desligado e isolamento entre peers ligado por padrão: a VPN não vira saída de internet nem ponte entre clientes sem decisão explícita.
- Com NAT, `--block-private` (padrão em servidor novo) impede que um peer `full` alcance redes privadas e o metadata do provedor, exceto as redes que você declarou.
- Porta validada contra outras interfaces e contra qualquer socket UDP já aberto no host.
- `flock` impede duas alterações simultâneas na mesma interface.
- `server del` grava backup completo (600) antes de apagar e só remove o estado depois de confirmar que a interface caiu.
- `update` só aceita release assinada com a chave minisign embutida no script; faz backup, troca atômica e rollback. Roda no `wgm-update.service`, fora do sandbox do painel.
- Backups com chaves privadas nunca são servidos pelo painel.
- Firewall do host nunca é alterado; nada de `flush ruleset`.

Vulnerabilidade? Siga o [SECURITY.md](SECURITY.md), não abra issue pública.

## Testes antes de produção

| Teste | Comando | Esperado |
|---|---|---|
| Serviço | `systemctl is-active wg-quick@wg0` | `active` |
| Porta | `ss -Hlun 'sport = :51820'` | uma linha com o socket |
| Porta repetida | `wg-server-manager -i wgtest init -a 10.98.0.1/24 -p 51820` | recusado com o nome da interface |
| Porta chegando | `tcpdump -ni any udp port 51820` enquanto o peer conecta | pacotes de entrada e saída |
| Boot | `reboot` e depois `wg show wg0` | interface de volta com todos os peers |
| Tabela própria | `nft list table inet wgm_wg0` | regras de isolamento e invalid |
| Handshake | `wg-server-manager peer list` após conectar o peer | handshake de poucos segundos |
| Sem queda ao incluir peer | ping contínuo de um peer enquanto roda `peer add` | nenhuma perda |
| Rota da LAN do site | `ip route show dev wg0` | LAN do peer `site` presente |
| Isolamento | de um peer, ping no IP de outro peer | falha |
| Conflito de LAN | `peer add X -t site -L <LAN de outro peer>` | recusado com mensagem |
| Remoção | `peer del NOME -y` e reconectar com a config antiga | sem handshake; rota removida |
| Firewall do host | `wg-server-manager status` | nenhum aviso pendente, ou ação tomada |
| Bloqueio de privados | de um peer `full`, abrir conexão para um IP privado não declarado; depois `nft list table inet wgm_wg0` | conexão não abre e o contador do `drop` sobe |
| Declarado continua liberado | do mesmo peer, acessar uma rede passada em `-l` ou `-L` | abre |

## Solução de problemas

### Handshake "nunca"

- **Sintoma:** `peer list` mostra o peer sem handshake; o cliente fica tentando.
- **Causa raiz:** pacote UDP não chega ao servidor (porta bloqueada no provedor, no host ou sem encaminhamento na borda), endpoint errado, chave pública trocada ou relógio muito fora.
- **Ação corretiva:** rode `tcpdump -ni any udp port 51820` no servidor enquanto o peer tenta. Sem pacote: libere a porta no provedor e na borda e confira o `status`. Com pacote e sem resposta: confira o endpoint (`server set -e`) e a chave pública do peer.
- **Prevenção:** valide a porta com o `tcpdump` antes de distribuir configs; use `--pubkey` para o peer gerar a chave e evitar troca.

### `init` recusa a porta

- **Sintoma:** `[erro] Porta 51820/udp ja esta em uso neste host` ou `ja usada pela interface ...`.
- **Causa raiz:** outro socket UDP já escuta nessa porta (WireGuard criado à mão, OpenVPN, DNS) ou outra interface do script já a usa.
- **Ação corretiva:** veja quem usa com `ss -lunp 'sport = :51820'` e `wg show all listen-port`; escolha outra porta com `-p`.
- **Prevenção:** reserve uma faixa de portas para os túneis e documente qual interface usa cada uma.

### Handshake ok, sem tráfego para a LAN do site

- **Sintoma:** o peer `site` conecta, mas hosts da LAN dele não respondem.
- **Causa raiz:** `ip_forward` desligado no roteador do site, firewall do site bloqueando o forward, ou `-L` não cadastrado no servidor.
- **Ação corretiva:** confira `ip route show dev wg0` no servidor; se a LAN não aparece, rode `peer allowed NOME -L <rede>`. No site, libere o forward entre a interface WireGuard e a LAN.
- **Prevenção:** cadastre o `-L` já no `peer add` e use o script `--mikrotik`, que traz o lembrete do forward.

### Cliente navega, mas não acessa a rede interna

- **Sintoma:** com a VPN ligada, internet funciona e a rede da empresa não.
- **Causa raiz:** o `-A` do peer não inclui a rede interna.
- **Ação corretiva:** `peer allowed NOME -A auto` e reexporte com `peer show`.
- **Prevenção:** declare as redes atrás do servidor com `-l` no `init`; o `auto` passa a incluí-las.

### Tráfego chega ao servidor e para

- **Sintoma:** ping no IP do túnel do servidor responde; nada além dele.
- **Causa raiz:** forward bloqueado no host (`FORWARD DROP` do Docker, firewalld ou chain nftables com `policy drop`).
- **Ação corretiva:** aplique os comandos que o `status` mostra e grave-os no arquivo do firewall.
- **Prevenção:** rode `status` depois de qualquer mudança no firewall do host ou atualização do Docker.

### Handshake ok, mas o cliente com `-A full` não navega

- **Sintoma:** `latest handshake` recente, o contador de recebido do servidor sobe e o de enviado quase não, e o cliente não abre nada.
- **Causa raiz:** o forward do host barra o túnel. Um `policy drop` em outra tabela (Docker, ufw, nftables próprio) derruba o que sai da interface do túnel para a saída de internet, e o `accept` da tabela do script não anula o `drop` de outra.
- **Ação corretiva:** `nft list ruleset | grep -n -i -E "hook forward|policy"` mostra quem barra. Libere só `iifname <iface-do-tunel> oifname <iface-de-saida>` e o retorno `ct state established,related`, no arquivo que carrega essa tabela. Com Docker, as regras vão na cadeia `DOCKER-USER`.
- **Prevenção:** rode `status` depois de mudar o firewall do host ou atualizar o Docker; mantenha as regras do túnel no mesmo arquivo/script que monta o firewall, para sobreviverem a reboot e a restart do Docker.

### Windows: "PING: falha na transmissão. Falha geral." com o túnel ativo

- **Sintoma:** o app mostra handshake, mas o `ping` falha nem para o IP do servidor e o `ipconfig` mostra o adaptador do túnel sem endereço IPv4.
- **Causa raiz:** a config do túnel no Windows está sem `Address` em `[Interface]`, então o adaptador não recebe IPv4. Costuma acontecer quando a chave privada do peer não está no servidor (peer criado com `--pubkey` ou depois de `peer wipe-key`): o `peer show` imprime `PrivateKey = <CHAVE_PRIVADA_DO_PEER>` como espaço a preencher, e o túnel acaba montado à mão.
- **Ação corretiva:** no app, desative o túnel, clique em Editar e deixe `[Interface]` com `Address`, `MTU` e `DNS` como o `peer show` mostrou, **mantendo a `PrivateKey` que já está no app**. Não cole a config inteira por cima.
- **Prevenção:** confira com `ipconfig` que o adaptador ganhou o IPv4 do peer antes de testar.

### Bloqueio de privados barra um destino que preciso

- **Sintoma:** com `--block-private yes`, um peer não alcança uma rede interna que alcançava antes.
- **Causa raiz:** a rede não foi declarada, então cai no bloqueio.
- **Ação corretiva:** declare a rede com `server set -l` (atrás do servidor) ou `peer allowed NOME -L` (atrás de um peer `site`). Se o motivo for outro, `server set --block-private no` desliga.
- **Prevenção:** declare toda rede privada que os peers devam alcançar; é a mesma declaração que o `-A auto` já usa.

### DNS não funciona no cliente Linux

- **Sintoma:** túnel ativo, nomes não resolvem; `wg-quick` reclama de `resolvconf`.
- **Causa raiz:** o `wg-quick` usa `resolvconf` para aplicar a linha `DNS =` e ele não está instalado.
- **Ação corretiva:** instale `resolvconf` ou `openresolv` no cliente.
- **Prevenção:** inclua o pacote na imagem padrão das estações Linux.

## Limitações

- IPv4 apenas.
- Não importa `.conf` existente: o `init` recusa sobrescrever.
- Porta de escuta fixa após o `init`. Para trocar, crie outra interface na porta nova, migre os peers e remova a antiga.

Decisões de projeto e alternativas avaliadas em [`docs/ADR-001-gerador-wireguard.md`](docs/ADR-001-gerador-wireguard.md) e [`docs/ADR-002-painel-web.md`](docs/ADR-002-painel-web.md). Para contribuir, veja o [CONTRIBUTING.md](CONTRIBUTING.md).

Licença [MIT](LICENSE). EdenCore / Sagarys.
