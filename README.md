# 🛰️ Radar de Tráfego Hostil

Sistema avançado de monitoramento de conexões de rede em tempo real para Windows, desenvolvido em Python com interface gráfica em Tkinter.  
O projeto atua como um radar defensivo capaz de identificar conexões suspeitas, bloquear IPs hostis automaticamente e aplicar regras de firewall em tempo real. ⚡

---

## 📌 Recursos

- 🔍 Monitoramento de conexões TCP em tempo real
- 🧠 Sistema de score para detectar comportamento suspeito
- 🚫 Bloqueio automático de IPs hostis
- 🔒 Modo Lockdown para bloqueio total da rede
- 🔓 Restauração automática das regras do firewall
- 📊 Interface gráfica estilo terminal cyber
- ⚡ Encerramento automático de processos suspeitos
- 🛡️ Lista de IPs e processos seguros
- 📁 Geração de relatório de IPs hostis
- 🖥️ Monitor de uso de CPU/RAM do próprio radar

---

# 🧪 Tecnologias Utilizadas

- Python 3
- Tkinter
- Psutil
- Netsh (Windows Firewall)
- Threads
- Queue
- IPAddress

---

# 📸 Interface

O sistema exibe:

- Status do radar
- Uso de CPU/RAM
- Quantidade de conexões
- Lista de IPs conectados
- Score de ameaça
- Status das conexões
- Logs em tempo real

---

# ⚙️ Funcionamento

O radar analisa todas as conexões `ESTABLISHED` da máquina.

Cada IP recebe um score baseado em:

- Quantidade de conexões
- Frequência
- Comportamento repetitivo

Quando o score ultrapassa o limite definido:

- O IP é bloqueado via firewall
- O processo relacionado pode ser encerrado
- Um relatório é salvo automaticamente

---

# 🛡️ Proteções Inclusas

## IPs seguros

IPs definidos manualmente não serão bloqueados.

Exemplo:

```python
SAFE_IPS = [
    "128.116.86.3"
]


## 🛡️ Processos seguros

Jogos, navegadores e aplicativos confiáveis ficam protegidos:

- Steam
- Epic Games
- Roblox
- Chrome
- Discord
- WhatsApp
- OBS

---

# 🔒 Lockdown Mode

O botão `LOCKDOWN` ativa bloqueio total de conexões:

- Entrada
- Saída

Ideal para situações críticas ou análise isolada da máquina.

---

# 🔓 Restore Firewall

O botão `RESTORE`:

- Remove regras criadas
- Limpa bloqueios
- Restaura o firewall padrão do Windows

---

# 📂 Estrutura do Projeto

```bash
.
├── main.py
├── relatorio_hostil.txt
└── README.md
