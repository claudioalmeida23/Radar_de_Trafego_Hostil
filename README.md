# 🛰️ Radar de Tráfego Hostil

Aplicação desktop em **Python + Tkinter** para monitorar conexões de rede ativas em tempo real, calcular um score de risco por IP remoto, cruzar esse IP com listas públicas de ameaças conhecidas e, quando necessário, **bloquear automaticamente no Firewall do Windows** — tudo através de uma interface gráfica local, sem depender de serviços externos pagos.

> ⚠️ **Aviso importante**: este projeto manipula o firewall do sistema operacional (via `netsh`) e pode encerrar processos automaticamente. Use por sua conta e risco, entenda o código antes de rodar com privilégios de administrador, e só rode em máquinas que você administra.

---

## 📋 Índice

- [Visão geral](#-visão-geral)
- [Principais funcionalidades](#-principais-funcionalidades)
- [Ferramentas e tecnologias utilizadas](#-ferramentas-e-tecnologias-utilizadas)
- [Arquitetura do código](#-arquitetura-do-código)
- [Arquivos gerados em disco](#-arquivos-gerados-em-disco)
- [Como funciona o score de risco](#-como-funciona-o-score-de-risco)
- [Fontes de threat intelligence](#-fontes-de-threat-intelligence)
- [Requisitos](#-requisitos)
- [Instalação](#-instalação)
- [Como usar](#-como-usar)
- [Configurações disponíveis](#-configurações-disponíveis)
- [Compatibilidade com outros sistemas operacionais](#-compatibilidade-com-outros-sistemas-operacionais)
- [Segurança e limitações conhecidas](#-segurança-e-limitações-conhecidas)
- [Roadmap / ideias futuras](#-roadmap--ideias-futuras)
- [Licença](#-licença)

---

## 🔎 Visão geral

O **Radar de Tráfego Hostil** varre periodicamente todas as conexões de rede estabelecidas pelo computador, identifica os IPs remotos, conta quantas conexões cada IP possui e atribui uma pontuação (**score**) de risco. Esse score é usado para classificar cada conexão em um dos status: `SEGURO`, `NORMAL`, `SUSPEITO`, `PERIGO` ou `HOSTIL`.

Quando um IP é considerado hostil — seja por excesso de conexões simultâneas, seja por constar em listas públicas de ameaças (malware C2, redes de spam/ataque) — o programa pode:

1. Registrar um relatório de "caçada" (`relatorio_hostil.txt`);
2. Criar regras de bloqueio no Firewall do Windows (entrada e saída) para aquele IP;
3. Encerrar automaticamente o processo local responsável pela conexão (exceto processos protegidos ou marcados como seguros).

Tudo isso é feito através de uma interface gráfica em tempo real, com log em tela e em arquivo.

---

## ✨ Principais funcionalidades

- **Monitoramento em tempo real** de conexões `ESTABLISHED` via `psutil`, atualizado a cada 5 segundos.
- **Dashboard visual** (Tkinter + `ttk.Treeview`) com IP, porta, processo, número de conexões, score e status, colorido por nível de risco.
- **Bloqueio automático** de IPs hostis usando regras de entrada/saída no `netsh advfirewall` do Windows.
- **Bloqueio e desbloqueio manual** de qualquer IP digitado pelo usuário, com confirmação opcional.
- **Modo LOCKDOWN**: bloqueia toda a entrada/saída de rede do computador com um clique (com confirmação).
- **RESTORE**: remove todas as regras de firewall criadas pelo programa e reseta o firewall do Windows ao padrão.
- **Threat Intelligence integrada e gratuita**: baixa e cruza automaticamente os IPs monitorados com duas listas públicas:
  - **Feodo Tracker** (IPs usados como servidores de Comando & Controle de malware);
  - **Spamhaus DROP** (blocos de rede/CIDR associados a atividade maliciosa).
- **Cache local de threat intel** (`radar_threat_intel.json`), com atualização automática a cada 6 horas em segundo plano, mesmo sem interação do usuário.
- **Persistência de estado**: IPs bloqueados e regras de firewall criadas são salvos em disco (`radar_state.json`), então se o app fechar de forma inesperada, ele "lembra" o que já estava bloqueado na próxima abertura.
- **Configuração 100% editável pela interface**, sem precisar tocar no código:
  - Limite de conexões para pontuação de score;
  - Score mínimo para considerar um IP `HOSTIL`;
  - Ativar/desativar encerramento automático de processo;
  - Ativar/desativar confirmação para bloqueio manual e para LOCKDOWN;
  - Listas editáveis de IPs seguros, whitelist, processos seguros e processos protegidos.
- **Elevação automática de privilégios** no Windows (o programa se reinicia como Administrador via UAC, pois `netsh` exige privilégio elevado).
- **Logging robusto em arquivo** (`radar_hostil.log`), garantindo que nenhum erro seja "engolido" silenciosamente.
- **Proteções de segurança embutidas** para evitar autossabotagem: nunca bloqueia `127.0.0.1`, `::1`, IPs privados/locais ou IPs da whitelist.

---

## 🧰 Ferramentas e tecnologias utilizadas

### Linguagem e interface
- **Python 3** — linguagem principal do projeto.
- **Tkinter / ttk** — biblioteca gráfica nativa do Python, usada para toda a interface (janelas, abas/`Notebook`, tabela `Treeview`, listboxes, botões, checkboxes, campos de entrada, caixas de diálogo `messagebox` e `simpledialog`).
- **`scrolledtext.ScrolledText`** — área de log com rolagem, exibida ao vivo no dashboard.

### Rede e sistema
- **`psutil`** — biblioteca externa usada para:
  - listar conexões de rede ativas (`psutil.net_connections`);
  - obter o processo responsável por cada conexão (`psutil.Process`);
  - medir uso de CPU e RAM do próprio processo do radar.
- **`subprocess`** — usado para executar comandos `netsh advfirewall firewall` (criar/remover regras) e `netsh advfirewall reset`, sempre com `timeout` e sem abrir janela de console (`CREATE_NO_WINDOW`).
- **`ipaddress`** — biblioteca padrão usada para validar IPs, identificar endereços privados/loopback e checar se um IP pertence a uma rede CIDR (usado no cruzamento com o Spamhaus DROP).
- **`ctypes`** — usado no Windows para verificar (`IsUserAnAdmin`) e solicitar elevação de privilégios (`ShellExecuteW` com o verbo `runas`), reiniciando o próprio script como administrador.

### Concorrência
- **`threading`** — todo o monitoramento roda em uma thread separada da interface gráfica, para não travar a UI. Também é usada para bloqueios/desbloqueios manuais e para a atualização de threat intel em segundo plano.
- **`threading.Timer`** — reagenda automaticamente a atualização das listas de ameaças a cada 6 horas (`ATUALIZACAO_INTERVALO_SEGUNDOS`).
- **`queue.Queue`** — fila thread-safe usada para a thread de monitoramento se comunicar com a thread principal (Tkinter), evitando atualizar widgets diretamente de outra thread.
- **`threading.Lock`** — protege estruturas de dados compartilhadas (lista de IPs bloqueados, regras criadas, cache de threat intel) contra condições de corrida.

### Persistência e dados
- **`json`** — formato usado para salvar/carregar configurações (`radar_config.json`), estado de bloqueios (`radar_state.json`) e cache de threat intel (`radar_threat_intel.json`).
- **`os`** — manipulação de caminhos de arquivo e verificação de sistema operacional.
- **`collections.defaultdict`** — usado para armazenar o histórico de horários de conexão e o score de cada IP sem precisar inicializar chaves manualmente.
- **`datetime`** — usado para timestamps de log, relatórios e histórico de conexões.

### Rede externa / Threat Intelligence
- **`urllib.request` / `urllib.error`** — usados para baixar, via HTTP, as listas públicas de ameaças diretamente das fontes oficiais (sem dependências externas de terceiros).
- **`logging`** — módulo padrão configurado para gravar todos os erros e eventos relevantes em `radar_hostil.log`, com data/hora e nível de severidade.

### Outros módulos padrão
- **`sys`** — usado para reiniciar o processo com privilégios elevados, repassando os argumentos originais.

---

## 🏗️ Arquitetura do código

O projeto é organizado em um único arquivo, dividido em seções bem definidas:

1. **Constantes de arquivos** — caminhos para config, estado, logs, relatório e cache de ameaças.
2. **Threat Intel** — funções para baixar (`baixar_listas_ameacas`), carregar (`carregar_cache_ameacas`) e salvar (`salvar_cache_ameacas`) as listas de IPs/redes maliciosos.
3. **Logging em arquivo** — configuração global do módulo `logging` e função utilitária `log_exception`.
4. **Auto Admin** — checagem e elevação de privilégios no Windows.
5. **Configuração padrão** — dicionário `CONFIG_PADRAO` com todos os valores default (limites, whitelist, processos seguros/protegidos), carregado/mesclado com o que já existir em disco.
6. **Estado persistente** — carregamento e salvamento de IPs bloqueados e regras de firewall criadas entre sessões.
7. **Classe `SecurityApp`** — o núcleo da aplicação:
   - `setup_ui` / `montar_dashboard` / `montar_config` — construção da interface (abas Dashboard e Configurações);
   - `conexao_segura` / `ip_e_ameaca_conhecida` / `ip_valido_para_bloqueio` — regras de decisão sobre cada IP;
   - `bloquear_ip` / `_desbloquear_ip` / `_encerrar_processos_do_ip` — ações efetivas no firewall e nos processos;
   - `monitor_loop` — laço principal de varredura de conexões, cálculo de score e disparo de bloqueios;
   - `process_ui_queue` — consome a fila e atualiza a interface com segurança entre threads;
   - `lockdown_mode` / `restore_firewall` — bloqueio total e restauração do firewall;
   - `ao_fechar` — trata o fechamento do app perguntando se deve manter ou remover os bloqueios ativos.

---

## 💾 Arquivos gerados em disco

Todos criados na mesma pasta do script:

| Arquivo | Conteúdo |
|---|---|
| `radar_config.json` | Configurações do usuário (limites, listas editáveis) |
| `radar_state.json` | IPs bloqueados e regras de firewall criadas na sessão |
| `radar_hostil.log` | Log completo de eventos e erros, com data/hora |
| `relatorio_hostil.txt` | Relatório acumulado de IPs classificados como hostis ("Modo Caçador") |
| `radar_threat_intel.json` | Cache local das listas públicas de ameaças (IPs + redes CIDR) |

---

## 🧮 Como funciona o score de risco

Para cada IP remoto (público, não privado/loopback) com conexão `ESTABLISHED`:

- Se o IP ou o processo estiver marcado como **seguro** → status `SEGURO`, score `0`.
- Se o IP constar em uma lista pública de ameaças → status `HOSTIL`, score `100`, bloqueio imediato.
- Caso contrário, o score é calculado por quantidade de conexões simultâneas daquele IP:
  - mais de 5 conexões → **+10**
  - mais de 15 conexões → **+20**
  - mais que o limite configurado (`limite_conexoes`, padrão 30) → **+30**
- Faixas de status resultantes:
  - `score < 20` → `NORMAL`
  - `score >= 20` → `SUSPEITO`
  - `score >= 40` → `PERIGO`
  - `score >= score_ataque` (padrão 50) → `HOSTIL` → gera relatório e bloqueio automático

Todos esses limites são ajustáveis na aba **Configurações**.

---

## 🌐 Fontes de threat intelligence

O radar consulta, gratuitamente e sem necessidade de API key, duas fontes públicas reconhecidas na comunidade de segurança:

- **[Feodo Tracker](https://feodotracker.abuse.ch/)** (abuse.ch) — lista de IPs únicos usados como infraestrutura de Comando & Controle (C2) de malware bancário.
- **[Spamhaus DROP](https://www.spamhaus.org/drop/)** — lista de blocos de rede (CIDR) sequestrados ou usados exclusivamente para atividade maliciosa.

As listas são baixadas na abertura do programa e depois automaticamente a cada 6 horas, com fallback para o cache local caso não haja conexão com a internet no momento.

---

## ✅ Requisitos

- **Windows** para todas as funcionalidades de firewall (bloqueio, LOCKDOWN, RESTORE). Em outros sistemas operacionais, o programa roda apenas em modo monitoramento (leitura), sem nenhuma ação de bloqueio.
- **Python 3.8+**
- Privilégios de **Administrador** (o próprio programa solicita elevação via UAC no Windows).
- Conexão com a internet (opcional, mas recomendada) para atualizar as listas de threat intelligence.

### Dependências Python

```
psutil
```

> Todas as demais bibliotecas usadas (`tkinter`, `threading`, `subprocess`, `ipaddress`, `json`, `os`, `logging`, `datetime`, `ctypes`, `sys`, `collections`, `queue`, `urllib`) já vêm com a instalação padrão do Python.

---

## 📦 Instalação

```bash
# Clone o repositório
git clone https://github.com/claudioalmeida23/Radar_de_Trafego_Hostil.git
cd Radar_de_Trafego_Hostil

# Crie um ambiente virtual (opcional, mas recomendado)
python -m venv venv
venv\Scripts\activate      # Windows

# Instale as dependências
pip install psutil
```

---

## ▶️ Como usar

```bash
python radar_de_trafego_hostil.py
```

No Windows, uma janela de UAC pedirá permissão de administrador — isso é necessário porque o programa manipula o firewall via `netsh`. Após aceitar, a interface abre automaticamente.

1. Clique em **INICIAR** para começar o monitoramento em tempo real.
2. Acompanhe a tabela do dashboard: cada linha é um IP remoto com conexão ativa, colorida conforme o status.
3. Use o campo **IP manual** para bloquear ou desbloquear um IP específico a qualquer momento.
4. Use **🔒 LOCKDOWN** em uma emergência para bloquear toda a rede do computador.
5. Use **🔓 RESTORE** para remover todas as regras criadas pelo programa e voltar o firewall ao padrão do Windows.
6. Ajuste limites e listas na aba **Configurações**, sem precisar editar nenhum arquivo manualmente.

Ao fechar o programa com IPs ainda bloqueados, ele pergunta se você quer manter os bloqueios ativos ou restaurar o firewall antes de sair.

---

## ⚙️ Configurações disponíveis

Editáveis diretamente pela aba **Configurações** (persistidas em `radar_config.json`):

- `limite_conexoes` — a partir de quantas conexões simultâneas um IP começa a pontuar;
- `score_ataque` — score mínimo para um IP virar `HOSTIL`;
- `matar_processo_em_hostil` — encerrar automaticamente o processo local ao bloquear um IP hostil;
- `confirmar_bloqueio_manual` — pedir confirmação antes de bloquear um IP manualmente;
- `confirmar_lockdown` — pedir confirmação antes de ativar o LOCKDOWN total;
- `whitelist` — IPs que nunca serão bloqueados (por padrão, `127.0.0.1` e `::1`);
- `safe_ips` — IPs sempre tratados como seguros (score zerado);
- `safe_processos` — processos conhecidos (navegadores, jogos, apps de chat) que não geram alerta mesmo com muitas conexões;
- `processos_protegidos` — processos essenciais do Windows que nunca são encerrados automaticamente.

---

## 🖥️ Compatibilidade com outros sistemas operacionais

Fora do Windows, o programa detecta o sistema operacional e:

- **não tenta elevar privilégios** via UAC;
- **não executa nenhum comando `netsh`** (bloqueio, LOCKDOWN e RESTORE ficam desabilitados/avisam o usuário);
- continua funcionando normalmente como **ferramenta de monitoramento e alerta**, exibindo o dashboard, os scores e o log.

---

## 🔐 Segurança e limitações conhecidas

- O programa **nunca** bloqueia IPs de loopback, IPs privados/locais ou IPs da whitelist — proteção para evitar que o usuário derrube a própria rede local.
- Erros são sempre registrados em `radar_hostil.log` (nenhuma exceção é silenciada), facilitando o diagnóstico de falhas.
- O bloqueio automático de IPs e o encerramento de processos são ações **agressivas**: revise os limites de score e as listas de processos protegidos/seguros antes de deixar o modo automático ativo em uma máquina de produção.
- As listas de threat intelligence são de terceiros (abuse.ch e Spamhaus); a qualidade da detecção depende da atualização e cobertura dessas fontes.
- O `netsh` e a elevação de privilégios são específicos do Windows; não há suporte a bloqueio real em Linux/macOS nesta versão.

---

## 🗺️ Roadmap / ideias futuras

- [ ] Suporte a bloqueio nativo em Linux (via `iptables`/`nftables`) e macOS (via `pf`).
- [ ] Notificações do sistema (toast/tray) para eventos `HOSTIL`.
- [ ] Exportação do relatório em formatos adicionais (CSV/JSON).
- [ ] Suporte a múltiplas listas de threat intel configuráveis pelo usuário.
- [ ] Testes automatizados para as funções de decisão (`conexao_segura`, `ip_valido_para_bloqueio`, cálculo de score).

---

## 📄 Licença

Este projeto está licenciado sob a **Licença MIT** — você pode usar, copiar, modificar e distribuir o código livremente, inclusive para fins comerciais, desde que mantenha o aviso de copyright e a licença original.

Veja o arquivo [`LICENSE`](./LICENSE) para o texto completo. Caso ele ainda não exista no repositório, adicione um com o seguinte conteúdo:

```
MIT License

Copyright (c) 2026 Claudio Almeida

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

Desenvolvido por **Claudio Almeida**.
