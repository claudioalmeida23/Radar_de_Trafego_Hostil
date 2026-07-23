import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox, simpledialog
import psutil
import threading
import time
import subprocess
import ipaddress
import json
import os
import logging
from datetime import datetime
import ctypes
import sys
from collections import defaultdict
import queue
import urllib.request
import urllib.error

# =========================================================
# CONSTANTES DE ARQUIVOS
# =========================================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_FILE = os.path.join(BASE_DIR, "radar_config.json")
STATE_FILE = os.path.join(BASE_DIR, "radar_state.json")
LOG_FILE = os.path.join(BASE_DIR, "radar_hostil.log")
RELATORIO_FILE = os.path.join(BASE_DIR, "relatorio_hostil.txt")
THREAT_CACHE_FILE = os.path.join(BASE_DIR, "radar_threat_intel.json")

# =========================================================
# THREAT INTEL (listas públicas de IPs maliciosos conhecidos)
# =========================================================

SPAMHAUS_DROP_URL = "https://www.spamhaus.org/drop/drop.txt"
FEODO_TRACKER_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"
ATUALIZACAO_INTERVALO_SEGUNDOS = 6 * 60 * 60  # 6 horas


def _baixar_texto(url, timeout=15):
    req = urllib.request.Request(url, headers={"User-Agent": "RadarTraficoHostil/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="ignore")


def baixar_listas_ameacas():
    """Baixa listas públicas e gratuitas de ameaças conhecidas.
    Retorna (ips_unicos:set, redes_cidr:list[str], erros:list[str])."""

    ips_unicos = set()
    redes_cidr = []
    erros = []

    # --- Feodo Tracker: lista de IPs únicos usados por malware ---
    try:
        texto = _baixar_texto(FEODO_TRACKER_URL)
        for linha in texto.splitlines():
            linha = linha.strip()
            if not linha or linha.startswith("#"):
                continue
            ips_unicos.add(linha)
    except Exception as e:
        erros.append(f"Feodo Tracker: {e}")

    # --- Spamhaus DROP: lista de blocos de rede (CIDR) ---
    try:
        texto = _baixar_texto(SPAMHAUS_DROP_URL)
        for linha in texto.splitlines():
            linha = linha.strip()
            if not linha or linha.startswith(";"):
                continue
            rede = linha.split(";")[0].strip()
            if rede:
                redes_cidr.append(rede)
    except Exception as e:
        erros.append(f"Spamhaus DROP: {e}")

    return ips_unicos, redes_cidr, erros


def carregar_cache_ameacas():
    if os.path.exists(THREAT_CACHE_FILE):
        try:
            with open(THREAT_CACHE_FILE, "r", encoding="utf-8") as f:
                dados = json.load(f)
            return set(dados.get("ips", [])), dados.get("redes", []), dados.get("atualizado_em")
        except Exception as e:
            log_exception("Erro ao carregar cache de ameaças", e)
    return set(), [], None


def salvar_cache_ameacas(ips, redes):
    try:
        with open(THREAT_CACHE_FILE, "w", encoding="utf-8") as f:
            json.dump({
                "ips": list(ips),
                "redes": redes,
                "atualizado_em": datetime.now().isoformat()
            }, f)
    except Exception as e:
        log_exception("Erro ao salvar cache de ameaças", e)

# =========================================================
# LOG EM ARQUIVO (além do painel na tela)
# =========================================================

logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    encoding="utf-8"
)


def log_exception(contexto, erro):
    """Nunca engolir erro em silêncio: sempre registra no log de arquivo."""
    logging.error(f"{contexto}: {erro}")


# =========================================================
# AUTO ADMIN
# =========================================================

def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except Exception:
        return False


def run_as_admin():
    ctypes.windll.shell32.ShellExecuteW(
        None,
        "runas",
        sys.executable,
        " ".join([f'"{arg}"' for arg in sys.argv]),
        None,
        1
    )


if os.name == "nt":
    if not is_admin():
        run_as_admin()
        sys.exit()
else:
    # O programa depende de netsh (Windows). Em outro SO, avisa e segue
    # em modo "somente leitura" (sem bloqueio/kill) para não travar.
    print("Aviso: recursos de firewall (netsh) só funcionam no Windows. "
          "O radar vai rodar em modo monitoramento, sem bloqueios.")

# =========================================================
# CONFIG PADRÃO (usada só na primeira execução)
# =========================================================

CONFIG_PADRAO = {
    "limite_conexoes": 30,
    "score_ataque": 50,
    "max_historico": 100,
    "confirmar_bloqueio_manual": True,
    "confirmar_lockdown": True,
    "matar_processo_em_hostil": True,
    "whitelist": ["127.0.0.1", "::1"],
    "safe_ips": ["128.116.86.3"],
    "processos_protegidos": [
        "svchost.exe", "explorer.exe", "system", "registry",
        "wininit.exe", "services.exe", "lsass.exe", "csrss.exe",
        "smss.exe", "winlogon.exe"
    ],
    "safe_processos": [
        "steam.exe", "steamservice.exe",
        "epicgameslauncher.exe", "epicwebhelper.exe",
        "robloxplayerbeta.exe", "robloxstudiobeta.exe",
        "chrome.exe", "msedge.exe", "firefox.exe", "opera.exe",
        "discord.exe", "whatsapp.exe", "obs64.exe"
    ]
}


def carregar_config():
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                cfg = json.load(f)
            # garante que chaves novas existam mesmo em config antiga
            for chave, valor in CONFIG_PADRAO.items():
                cfg.setdefault(chave, valor)
            return cfg
        except Exception as e:
            log_exception("Erro ao carregar config, usando padrão", e)
    return json.loads(json.dumps(CONFIG_PADRAO))  # cópia profunda


def salvar_config(cfg):
    try:
        with open(CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2, ensure_ascii=False)
    except Exception as e:
        log_exception("Erro ao salvar config", e)


def carregar_estado():
    """Recupera regras de firewall e IPs bloqueados de uma sessão anterior
    (por exemplo, se o app fechou sem clicar em RESTORE)."""
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception as e:
            log_exception("Erro ao carregar estado", e)
    return {"regras_criadas": [], "bloqueados": []}


def salvar_estado(regras_criadas, bloqueados):
    try:
        with open(STATE_FILE, "w", encoding="utf-8") as f:
            json.dump({
                "regras_criadas": regras_criadas,
                "bloqueados": list(bloqueados)
            }, f, indent=2, ensure_ascii=False)
    except Exception as e:
        log_exception("Erro ao salvar estado", e)


# =========================================================
# APP
# =========================================================

class SecurityApp:

    def __init__(self, root):

        self.root = root
        self.root.title("🛰️ Radar de Tráfego Hostil")
        self.root.geometry("1350x820")
        self.root.configure(bg="#0d1117")
        self.root.protocol("WM_DELETE_WINDOW", self.ao_fechar)

        self.cfg = carregar_config()

        self.monitorando = False
        self.lock = threading.Lock()  # protege estruturas compartilhadas

        estado_anterior = carregar_estado()
        self.bloqueados = set(estado_anterior.get("bloqueados", []))
        self.regras_criadas = list(estado_anterior.get("regras_criadas", []))

        self.historico_ips = defaultdict(list)
        self.score_ips = defaultdict(int)

        self.ui_queue = queue.Queue()

        self.processo_radar = psutil.Process()

        # threat intel (listas de IPs/redes maliciosos conhecidos)
        ips_cache, redes_cache, atualizado_em = carregar_cache_ameacas()
        self.threat_ips = ips_cache
        self.threat_redes = [ipaddress.ip_network(r, strict=False) for r in redes_cache
                              if self._rede_valida(r)]
        self.threat_atualizado_em = atualizado_em

        self.setup_ui()

        # atualiza em segundo plano ao abrir, e depois periodicamente
        threading.Thread(target=self.atualizar_threat_intel, kwargs={"silencioso": True},
                          daemon=True).start()

        if self.bloqueados:
            self.safe_log(
                f"ℹ️ {len(self.bloqueados)} IP(s) já estavam bloqueados de "
                f"uma sessão anterior (use RESTORE para limpar se quiser)."
            )

        self.root.after(100, self.process_ui_queue)

    # =====================================================
    # UI
    # =====================================================

    def setup_ui(self):

        header = tk.Frame(self.root, bg="#0d1117")
        header.pack(fill="x", pady=8)

        self.lbl_status = tk.Label(
            header, text="OFFLINE", fg="red", bg="#0d1117",
            font=("Consolas", 14, "bold")
        )
        self.lbl_status.pack(side="left", padx=10)

        self.lbl_cpu = tk.Label(
            header, text="CPU: 0%", fg="#00ff9c", bg="#0d1117",
            font=("Consolas", 10, "bold")
        )
        self.lbl_cpu.pack(side="left", padx=20)

        self.lbl_ram = tk.Label(
            header, text="RAM: 0 MB", fg="#00ff9c", bg="#0d1117",
            font=("Consolas", 10, "bold")
        )
        self.lbl_ram.pack(side="left", padx=20)

        self.lbl_conns = tk.Label(
            header, text="CONEXÕES: 0", fg="#00ff9c", bg="#0d1117",
            font=("Consolas", 10, "bold")
        )
        self.lbl_conns.pack(side="left", padx=20)

        self.btn_toggle = tk.Button(
            header, text="INICIAR", command=self.toggle_monitor,
            bg="green", fg="white", font=("Consolas", 10, "bold")
        )
        self.btn_toggle.pack(side="right", padx=5)

        self.btn_lock = tk.Button(
            header, text="🔒 LOCKDOWN", command=self.lockdown_mode,
            bg="red", fg="white", font=("Consolas", 10, "bold")
        )
        self.btn_lock.pack(side="right", padx=5)

        self.btn_restore = tk.Button(
            header, text="🔓 RESTORE", command=self.restore_firewall,
            bg="blue", fg="white", font=("Consolas", 10, "bold")
        )
        self.btn_restore.pack(side="right", padx=5)

        # =====================================================
        # ABAS (Dashboard / Configurações / Sobre)
        # =====================================================

        style = ttk.Style()
        try:
            style.theme_use("clam")
        except Exception:
            pass

        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=10, pady=5)

        self.aba_dashboard = tk.Frame(self.notebook, bg="#0d1117")
        self.aba_config = tk.Frame(self.notebook, bg="#0d1117")

        self.notebook.add(self.aba_dashboard, text="  Dashboard  ")
        self.notebook.add(self.aba_config, text="  Configurações  ")

        self.montar_dashboard(self.aba_dashboard)
        self.montar_config(self.aba_config)

    def montar_dashboard(self, parent):

        barra_manual = tk.Frame(parent, bg="#0d1117")
        barra_manual.pack(fill="x", pady=(6, 2))

        tk.Label(
            barra_manual, text="IP manual:", fg="white", bg="#0d1117",
            font=("Consolas", 9)
        ).pack(side="left", padx=(4, 4))

        self.entry_ip_manual = tk.Entry(barra_manual, width=20)
        self.entry_ip_manual.pack(side="left", padx=4)

        tk.Button(
            barra_manual, text="Bloquear IP", command=self.bloquear_ip_manual,
            bg="#8b0000", fg="white", font=("Consolas", 9, "bold")
        ).pack(side="left", padx=4)

        tk.Button(
            barra_manual, text="Desbloquear selecionado / IP acima",
            command=self.desbloquear_ip_selecionado,
            bg="#00509e", fg="white", font=("Consolas", 9, "bold")
        ).pack(side="left", padx=4)

        columns = ("IP", "PORTA", "PROCESSO", "CONEXÕES", "SCORE", "STATUS")

        self.tree = ttk.Treeview(parent, columns=columns, show="headings")

        for col in columns:
            self.tree.heading(col, text=col)
            self.tree.column(col, width=180)

        # cores por status
        self.tree.tag_configure("SEGURO", background="#0d1117", foreground="#6fd38f")
        self.tree.tag_configure("NORMAL", background="#0d1117", foreground="#c9d1d9")
        self.tree.tag_configure("SUSPEITO", background="#332900", foreground="#ffcc00")
        self.tree.tag_configure("PERIGO", background="#3a1a00", foreground="#ff9933")
        self.tree.tag_configure("HOSTIL", background="#3a0000", foreground="#ff4d4d")

        self.tree.pack(fill="both", expand=True, padx=10, pady=10)

        self.log_area = scrolledtext.ScrolledText(
            parent, height=10, bg="#010409", fg="#00ff9c",
            font=("Consolas", 10)
        )
        self.log_area.pack(fill="both", padx=10, pady=5)

        footer = tk.Label(
            parent, text="Claudio Almeida.CAAS", fg="gray", bg="#0d1117",
            font=("Consolas", 9)
        )
        footer.pack(side="bottom", fill="x", pady=5)

    def montar_config(self, parent):
        """Aba para editar limites e listas sem mexer no código."""

        wrapper = tk.Frame(parent, bg="#0d1117")
        wrapper.pack(fill="both", expand=True, padx=10, pady=10)

        # ---- threat intel (listas públicas de IPs maliciosos) ----
        frame_threat = tk.LabelFrame(
            wrapper, text="Listas de ameaças conhecidas (Spamhaus DROP + Feodo Tracker)",
            fg="white", bg="#0d1117", font=("Consolas", 10, "bold")
        )
        frame_threat.pack(fill="x", pady=6)

        linha_threat = tk.Frame(frame_threat, bg="#0d1117")
        linha_threat.pack(fill="x", padx=6, pady=4)

        status_inicial = "ainda não carregado nesta sessão"
        if self.threat_atualizado_em:
            status_inicial = (f"{len(self.threat_ips)} IPs / {len(self.threat_redes)} redes "
                               f"(cache local)")

        self.lbl_threat_status = tk.Label(
            linha_threat, text=f"Status: {status_inicial}", fg="#00ff9c", bg="#0d1117",
            font=("Consolas", 9)
        )
        self.lbl_threat_status.pack(side="left")

        tk.Button(
            linha_threat, text="Atualizar listas agora",
            command=lambda: threading.Thread(
                target=self.atualizar_threat_intel, daemon=True).start(),
            bg="#00509e", fg="white", font=("Consolas", 9, "bold")
        ).pack(side="right")

        # ---- limites numéricos ----
        frame_num = tk.LabelFrame(
            wrapper, text="Limites de detecção", fg="white", bg="#0d1117",
            font=("Consolas", 10, "bold")
        )
        frame_num.pack(fill="x", pady=6)

        self.var_limite_conexoes = tk.IntVar(value=self.cfg["limite_conexoes"])
        self.var_score_ataque = tk.IntVar(value=self.cfg["score_ataque"])
        self.var_matar_processo = tk.BooleanVar(value=self.cfg["matar_processo_em_hostil"])
        self.var_confirmar_manual = tk.BooleanVar(value=self.cfg["confirmar_bloqueio_manual"])
        self.var_confirmar_lockdown = tk.BooleanVar(value=self.cfg["confirmar_lockdown"])

        def linha(label, widget):
            f = tk.Frame(frame_num, bg="#0d1117")
            f.pack(fill="x", pady=2, padx=6)
            tk.Label(f, text=label, fg="white", bg="#0d1117", width=32, anchor="w",
                     font=("Consolas", 9)).pack(side="left")
            widget.pack(side="left")

        linha("Limite de conexões (score+10 / +20 / +30):",
              tk.Entry(frame_num, textvariable=self.var_limite_conexoes, width=8))
        linha("Score mínimo para considerar HOSTIL:",
              tk.Entry(frame_num, textvariable=self.var_score_ataque, width=8))
        linha("Encerrar processo quando IP virar HOSTIL:",
              tk.Checkbutton(frame_num, variable=self.var_matar_processo, bg="#0d1117"))
        linha("Pedir confirmação em bloqueio manual:",
              tk.Checkbutton(frame_num, variable=self.var_confirmar_manual, bg="#0d1117"))
        linha("Pedir confirmação antes do LOCKDOWN:",
              tk.Checkbutton(frame_num, variable=self.var_confirmar_lockdown, bg="#0d1117"))

        tk.Button(
            frame_num, text="Salvar limites", command=self.salvar_limites,
            bg="green", fg="white", font=("Consolas", 9, "bold")
        ).pack(pady=6)

        # ---- listas editáveis ----
        frame_listas = tk.Frame(wrapper, bg="#0d1117")
        frame_listas.pack(fill="both", expand=True, pady=6)

        self.lista_safe_ips = self._criar_lista_editavel(
            frame_listas, "IPs sempre seguros (SAFE_IPS)", "safe_ips", coluna=0
        )
        self.lista_whitelist = self._criar_lista_editavel(
            frame_listas, "Whitelist (nunca bloquear)", "whitelist", coluna=1
        )
        self.lista_safe_proc = self._criar_lista_editavel(
            frame_listas, "Processos seguros (jogos/apps)", "safe_processos", coluna=2
        )
        self.lista_prot_proc = self._criar_lista_editavel(
            frame_listas, "Processos protegidos (nunca matar)", "processos_protegidos", coluna=3
        )

        for i in range(4):
            frame_listas.grid_columnconfigure(i, weight=1)

    def _criar_lista_editavel(self, parent, titulo, chave_cfg, coluna):

        frame = tk.LabelFrame(
            parent, text=titulo, fg="white", bg="#0d1117",
            font=("Consolas", 9, "bold")
        )
        frame.grid(row=0, column=coluna, sticky="nsew", padx=4)

        listbox = tk.Listbox(frame, height=12, bg="#010409", fg="#00ff9c")
        listbox.pack(fill="both", expand=True, padx=4, pady=4)

        for item in self.cfg.get(chave_cfg, []):
            listbox.insert(tk.END, item)

        botoes = tk.Frame(frame, bg="#0d1117")
        botoes.pack(fill="x", pady=2)

        def adicionar():
            valor = simpledialog.askstring("Adicionar", f"Novo valor para {titulo}:")
            if valor:
                listbox.insert(tk.END, valor.strip())
                self._sync_lista(chave_cfg, listbox)

        def remover():
            sel = listbox.curselection()
            if sel:
                listbox.delete(sel[0])
                self._sync_lista(chave_cfg, listbox)

        tk.Button(botoes, text="+", command=adicionar, width=4,
                  bg="#00509e", fg="white").pack(side="left", padx=2)
        tk.Button(botoes, text="-", command=remover, width=4,
                  bg="#8b0000", fg="white").pack(side="left", padx=2)

        return listbox

    def _sync_lista(self, chave_cfg, listbox):
        self.cfg[chave_cfg] = list(listbox.get(0, tk.END))
        salvar_config(self.cfg)
        self.safe_log(f"⚙️ Lista '{chave_cfg}' atualizada.")

    def salvar_limites(self):
        try:
            limite = int(self.var_limite_conexoes.get())
            score = int(self.var_score_ataque.get())
        except (tk.TclError, ValueError):
            messagebox.showerror("Erro", "Limite e score precisam ser números inteiros.")
            return

        self.cfg["limite_conexoes"] = limite
        self.cfg["score_ataque"] = score
        self.cfg["matar_processo_em_hostil"] = bool(self.var_matar_processo.get())
        self.cfg["confirmar_bloqueio_manual"] = bool(self.var_confirmar_manual.get())
        self.cfg["confirmar_lockdown"] = bool(self.var_confirmar_lockdown.get())

        salvar_config(self.cfg)
        self.safe_log("⚙️ Configurações salvas.")

    # =====================================================
    # LOG
    # =====================================================

    def safe_log(self, msg):
        self.ui_queue.put(("LOG", msg))
        logging.info(msg)

    # =====================================================
    # CONEXÃO SEGURA
    # =====================================================

    def conexao_segura(self, ip, processo):
        try:
            if ip in self.cfg.get("safe_ips", []):
                return True

            processo = (processo or "").lower()

            for nome in self.cfg.get("safe_processos", []):
                if nome in processo:
                    return True

            return False
        except Exception as e:
            log_exception("Erro em conexao_segura", e)
            return False

    def _rede_valida(self, rede_str):
        try:
            ipaddress.ip_network(rede_str, strict=False)
            return True
        except ValueError:
            return False

    def ip_e_ameaca_conhecida(self, ip):
        """Checa o IP contra as listas públicas carregadas.
        Retorna (True, 'nome da fonte') ou (False, None)."""
        try:
            if ip in self.threat_ips:
                return True, "Feodo Tracker (C2 de malware)"

            ip_obj = ipaddress.ip_address(ip)
            for rede in self.threat_redes:
                if ip_obj in rede:
                    return True, "Spamhaus DROP"

        except Exception as e:
            log_exception("Erro ao checar threat intel", e)

        return False, None

    def atualizar_threat_intel(self, silencioso=False):
        """Baixa as listas públicas de ameaças. Roda em thread separada
        (rede pode ser lenta) e depois se reagenda sozinha a cada 6h."""

        if not silencioso:
            self.safe_log("🌐 Atualizando listas de ameaças conhecidas...")

        ips, redes, erros = baixar_listas_ameacas()

        if ips or redes:
            with self.lock:
                self.threat_ips = ips
                self.threat_redes = [ipaddress.ip_network(r, strict=False)
                                      for r in redes if self._rede_valida(r)]
                self.threat_atualizado_em = datetime.now().isoformat()

            salvar_cache_ameacas(ips, redes)

            self.safe_log(
                f"🌐 Listas de ameaças atualizadas: {len(ips)} IPs + "
                f"{len(redes)} redes conhecidas."
            )
            self.ui_queue.put(("THREAT_STATUS",
                                f"{len(ips)} IPs / {len(redes)} redes — "
                                f"atualizado {datetime.now().strftime('%d/%m %H:%M')}"))
        else:
            self.safe_log("⚠️ Não foi possível atualizar as listas de ameaças agora "
                           "(sem internet ou fonte fora do ar). Usando cache anterior.")

        for erro in erros:
            log_exception("Erro ao baixar lista de ameaças", erro)

        # reagenda a próxima atualização automática
        threading.Timer(
            ATUALIZACAO_INTERVALO_SEGUNDOS,
            self.atualizar_threat_intel,
            kwargs={"silencioso": True}
        ).start()

    def ip_valido_para_bloqueio(self, ip):
        """Nunca deixa bloquear loopback, IP privado ou whitelist —
        evita o usuário travar a própria rede local por engano."""
        try:
            ip_obj = ipaddress.ip_address(ip)
        except ValueError:
            return False, "IP inválido."

        if ip_obj.is_loopback:
            return False, "IP é loopback (127.0.0.1) — não pode ser bloqueado."
        if ip_obj.is_private:
            return False, "IP é da rede local/privada — bloqueio bloqueado por segurança."
        if ip in self.cfg.get("whitelist", []):
            return False, "IP está na whitelist."
        if ip in self.cfg.get("safe_ips", []):
            return False, "IP está marcado como seguro."

        return True, ""

    # =====================================================
    # BLOQUEAR IP (usado pelo monitor automático)
    # =====================================================

    def bloquear_ip(self, ip, origem="AUTO"):

        if os.name != "nt":
            self.safe_log(f"⚠️ Bloqueio de {ip} ignorado (netsh só existe no Windows).")
            return

        with self.lock:
            if ip in self.bloqueados:
                return

        valido, motivo = self.ip_valido_para_bloqueio(ip)
        if not valido:
            self.safe_log(f"⛔ Bloqueio de {ip} recusado: {motivo}")
            return

        try:
            nome_in = f"BLOCK_IN_{ip}"
            nome_out = f"BLOCK_OUT_{ip}"

            subprocess.run(
                ["netsh", "advfirewall", "firewall", "add", "rule",
                 f"name={nome_in}", "dir=in", "action=block", f"remoteip={ip}"],
                creationflags=subprocess.CREATE_NO_WINDOW, check=True, timeout=10
            )
            subprocess.run(
                ["netsh", "advfirewall", "firewall", "add", "rule",
                 f"name={nome_out}", "dir=out", "action=block", f"remoteip={ip}"],
                creationflags=subprocess.CREATE_NO_WINDOW, check=True, timeout=10
            )

            with self.lock:
                self.regras_criadas.extend([nome_in, nome_out])
                self.bloqueados.add(ip)
                salvar_estado(self.regras_criadas, self.bloqueados)

            self.safe_log(f"🚫 IP BLOQUEADO ({origem}): {ip}")

            if origem == "AUTO" and self.cfg.get("matar_processo_em_hostil", True):
                self._encerrar_processos_do_ip(ip)

        except subprocess.TimeoutExpired:
            self.safe_log(f"⏱️ Timeout ao criar regra de firewall para {ip}.")
        except subprocess.CalledProcessError as e:
            log_exception(f"Erro ao criar regra netsh para {ip}", e)
            self.safe_log(f"❌ Falha ao bloquear {ip} (veja o log de erros).")
        except Exception as e:
            log_exception(f"Erro inesperado ao bloquear {ip}", e)
            self.safe_log(f"❌ Erro ao bloquear {ip}: {e}")

    def _encerrar_processos_do_ip(self, ip):
        for conn in psutil.net_connections(kind="inet"):
            try:
                if not conn.raddr or conn.raddr.ip != ip or not conn.pid:
                    continue

                processo = psutil.Process(conn.pid)
                nome = processo.name().lower()

                if nome in [p.lower() for p in self.cfg.get("processos_protegidos", [])]:
                    continue
                if nome in [p.lower() for p in self.cfg.get("safe_processos", [])]:
                    continue

                processo.terminate()
                self.safe_log(f"⚡ PROCESSO ENCERRADO: {nome} (pid {conn.pid})")

            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
            except Exception as e:
                log_exception(f"Erro ao encerrar processo do IP {ip}", e)

    # =====================================================
    # BLOQUEIO / DESBLOQUEIO MANUAL (nova ferramenta)
    # =====================================================

    def bloquear_ip_manual(self):
        ip = self.entry_ip_manual.get().strip()
        if not ip:
            messagebox.showwarning("Aviso", "Digite um IP para bloquear.")
            return

        valido, motivo = self.ip_valido_para_bloqueio(ip)
        if not valido:
            messagebox.showerror("Bloqueio recusado", motivo)
            return

        if self.cfg.get("confirmar_bloqueio_manual", True):
            if not messagebox.askyesno(
                "Confirmar bloqueio",
                f"Bloquear o IP {ip} (entrada e saída) no firewall?"
            ):
                return

        threading.Thread(target=self.bloquear_ip, args=(ip, "MANUAL"), daemon=True).start()

    def desbloquear_ip_selecionado(self):
        """Desbloqueia o IP digitado na caixa manual, ou o selecionado na tabela."""
        ip = self.entry_ip_manual.get().strip()

        if not ip:
            selecionado = self.tree.selection()
            if selecionado:
                valores = self.tree.item(selecionado[0], "values")
                if valores:
                    ip = valores[0]

        if not ip:
            messagebox.showwarning("Aviso", "Selecione um IP na tabela ou digite um IP.")
            return

        with self.lock:
            if ip not in self.bloqueados:
                messagebox.showinfo("Info", f"{ip} não está na lista de bloqueados.")
                return

        threading.Thread(target=self._desbloquear_ip, args=(ip,), daemon=True).start()

    def _desbloquear_ip(self, ip):
        try:
            nome_in = f"BLOCK_IN_{ip}"
            nome_out = f"BLOCK_OUT_{ip}"

            for regra in (nome_in, nome_out):
                subprocess.run(
                    ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={regra}"],
                    check=False, creationflags=subprocess.CREATE_NO_WINDOW, timeout=10
                )

            with self.lock:
                self.bloqueados.discard(ip)
                self.regras_criadas = [
                    r for r in self.regras_criadas if r not in (nome_in, nome_out)
                ]
                salvar_estado(self.regras_criadas, self.bloqueados)

            self.safe_log(f"🔓 IP DESBLOQUEADO: {ip}")

        except Exception as e:
            log_exception(f"Erro ao desbloquear {ip}", e)
            self.safe_log(f"❌ Erro ao desbloquear {ip}: {e}")

    # =====================================================
    # MODO CAÇADOR (relatório)
    # =====================================================

    def modo_cacador(self, ip):
        relatorio = (
            "==================================================\n"
            "MODO CAÇADOR\n"
            "==================================================\n"
            f"IP: {ip}\n"
            f"SCORE: {self.score_ips[ip]}\n"
            f"HORÁRIO: {datetime.now()}\n"
            "==================================================\n"
        )
        try:
            with open(RELATORIO_FILE, "a", encoding="utf-8") as f:
                f.write(relatorio)
        except Exception as e:
            log_exception("Erro ao gravar relatório", e)

    # =====================================================
    # MONITOR
    # =====================================================

    def monitor_loop(self):

        while self.monitorando:

            try:
                tabela = []
                conexoes = psutil.net_connections(kind="inet")
                stats = {}
                total_conexoes = 0

                limite_conexoes = self.cfg.get("limite_conexoes", 30)
                score_ataque = self.cfg.get("score_ataque", 50)
                max_historico = self.cfg.get("max_historico", 100)

                for conn in conexoes:
                    try:
                        if not conn.raddr or conn.status != "ESTABLISHED":
                            continue
                        ip = conn.raddr.ip
                        ip_obj = ipaddress.ip_address(ip)
                        if ip_obj.is_loopback or ip_obj.is_private:
                            continue
                        stats[ip] = stats.get(ip, 0) + 1
                    except Exception:
                        pass

                for conn in conexoes:
                    try:
                        if not conn.raddr or conn.status != "ESTABLISHED":
                            continue

                        ip = conn.raddr.ip
                        porta = conn.raddr.port
                        ip_obj = ipaddress.ip_address(ip)

                        if ip_obj.is_loopback or ip_obj.is_private:
                            continue

                        total_conexoes += 1

                        processo = "DESCONHECIDO"
                        try:
                            if conn.pid:
                                processo = psutil.Process(conn.pid).name()
                        except (psutil.NoSuchProcess, psutil.AccessDenied):
                            pass

                        if self.conexao_segura(ip, processo):
                            tabela.append((ip, porta, processo, stats[ip], 0, "SEGURO"))
                            continue

                        eh_ameaca, fonte = self.ip_e_ameaca_conhecida(ip)
                        if eh_ameaca:
                            self.score_ips[ip] = 100
                            tabela.append((ip, porta, processo, stats[ip], 100, "HOSTIL"))
                            self.safe_log(
                                f"☠️ IP CONHECIDO COMO MALICIOSO ({fonte}): {ip}"
                            )
                            self.modo_cacador(ip)
                            self.bloquear_ip(ip, origem="THREAT-INTEL")
                            continue

                        self.historico_ips[ip].append(datetime.now().strftime("%H:%M:%S"))
                        if len(self.historico_ips[ip]) > max_historico:
                            self.historico_ips[ip].pop(0)

                        score = 0
                        if stats[ip] > 5:
                            score += 10
                        if stats[ip] > 15:
                            score += 20
                        if stats[ip] > limite_conexoes:
                            score += 30

                        self.score_ips[ip] = score

                        status = "NORMAL"
                        if score >= 20:
                            status = "SUSPEITO"
                        if score >= 40:
                            status = "PERIGO"
                        if score >= score_ataque:
                            status = "HOSTIL"

                        tabela.append((ip, porta, processo, stats[ip], score, status))

                        if score >= 20:
                            self.safe_log(f"⚠️ {status} | {ip} | SCORE={score}")

                        if score >= score_ataque:
                            self.modo_cacador(ip)
                            self.bloquear_ip(ip, origem="AUTO")

                    except Exception as e:
                        log_exception("Erro processando conexão", e)

                cpu = self.processo_radar.cpu_percent() / max(psutil.cpu_count(), 1)
                ram = self.processo_radar.memory_info().rss / 1024 / 1024

                self.ui_queue.put(("STATS", (round(cpu, 2), round(ram, 2), total_conexoes)))
                self.ui_queue.put(("TABLE", tabela))

                time.sleep(5)

            except Exception as e:
                log_exception("Erro no loop de monitoramento", e)
                self.safe_log(f"ERRO MONITOR: {e}")
                time.sleep(5)

    # =====================================================
    # UI QUEUE
    # =====================================================

    def process_ui_queue(self):
        try:
            while True:
                tipo, dados = self.ui_queue.get_nowait()

                if tipo == "LOG":
                    timestamp = datetime.now().strftime("%H:%M:%S")
                    self.log_area.insert(tk.END, f"[{timestamp}] {dados}\n")
                    self.log_area.yview(tk.END)

                elif tipo == "TABLE":
                    for item in self.tree.get_children():
                        self.tree.delete(item)
                    for row in dados:
                        status = row[-1]
                        self.tree.insert("", "end", values=row, tags=(status,))

                elif tipo == "STATS":
                    cpu, ram, conexoes = dados
                    self.lbl_cpu.config(text=f"CPU RADAR: {cpu}%")
                    self.lbl_ram.config(text=f"RAM: {ram} MB")
                    self.lbl_conns.config(text=f"CONEXÕES: {conexoes}")

                elif tipo == "THREAT_STATUS":
                    self.lbl_threat_status.config(text=f"Status: {dados}")

                self.ui_queue.task_done()

        except queue.Empty:
            pass

        self.root.after(100, self.process_ui_queue)

    # =====================================================
    # CONTROLE
    # =====================================================

    def toggle_monitor(self):
        if not self.monitorando:
            self.monitorando = True
            self.lbl_status.config(text="ATIVO", fg="#00ff00")
            self.btn_toggle.config(text="PARAR", bg="red")
            threading.Thread(target=self.monitor_loop, daemon=True).start()
            self.safe_log("🟢 RADAR ATIVADO")
        else:
            self.monitorando = False
            self.lbl_status.config(text="OFFLINE", fg="red")
            self.btn_toggle.config(text="INICIAR", bg="green")
            self.safe_log("🔴 RADAR DESATIVADO")

    # =====================================================
    # LOCKDOWN (agora com confirmação, pois bloqueia TODA a rede)
    # =====================================================

    def lockdown_mode(self):
        if os.name != "nt":
            messagebox.showerror("Indisponível", "LOCKDOWN depende do netsh (Windows).")
            return

        if self.cfg.get("confirmar_lockdown", True):
            confirmado = messagebox.askyesno(
                "⚠️ Confirmar LOCKDOWN",
                "Isso vai bloquear TODA a entrada e saída de rede do computador, "
                "inclusive internet, até você clicar em RESTORE.\n\n"
                "Tem certeza que quer continuar?"
            )
            if not confirmado:
                return

        try:
            self.safe_log("🔒 LOCKDOWN ATIVADO")

            comandos = [
                ["netsh", "advfirewall", "firewall", "add", "rule",
                 "name=LOCKDOWN_IN", "dir=in", "action=block", "remoteip=any"],
                ["netsh", "advfirewall", "firewall", "add", "rule",
                 "name=LOCKDOWN_OUT", "dir=out", "action=block", "remoteip=any"]
            ]

            for cmd in comandos:
                subprocess.run(cmd, creationflags=subprocess.CREATE_NO_WINDOW,
                                check=True, timeout=10)

            with self.lock:
                self.regras_criadas.extend(["LOCKDOWN_IN", "LOCKDOWN_OUT"])
                salvar_estado(self.regras_criadas, self.bloqueados)

            self.safe_log("☢️ BLOQUEIO TOTAL ATIVADO")

        except Exception as e:
            log_exception("Erro no lockdown", e)
            self.safe_log(f"ERRO LOCKDOWN: {e}")

    # =====================================================
    # RESTORE
    # =====================================================

    def restore_firewall(self):
        if os.name != "nt":
            messagebox.showerror("Indisponível", "RESTORE depende do netsh (Windows).")
            return

        if not messagebox.askyesno(
            "Confirmar RESTORE",
            "Isso remove todas as regras criadas por este programa e reseta o "
            "firewall do Windows para o padrão. Continuar?"
        ):
            return

        try:
            self.safe_log("🔓 RESTAURANDO FIREWALL")

            with self.lock:
                regras = list(self.regras_criadas)

            for regra in regras:
                subprocess.run(
                    ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={regra}"],
                    check=False, creationflags=subprocess.CREATE_NO_WINDOW, timeout=10
                )

            with self.lock:
                self.regras_criadas.clear()
                self.bloqueados.clear()
                salvar_estado(self.regras_criadas, self.bloqueados)

            subprocess.run(["netsh", "advfirewall", "reset"],
                            creationflags=subprocess.CREATE_NO_WINDOW, timeout=15)

            self.safe_log("✔ FIREWALL RESTAURADO")

        except Exception as e:
            log_exception("Erro no restore", e)
            self.safe_log(f"ERRO RESTORE: {e}")

    # =====================================================
    # FECHAR APP
    # =====================================================

    def ao_fechar(self):
        if self.bloqueados or self.regras_criadas:
            resposta = messagebox.askyesnocancel(
                "Sair",
                f"Existem {len(self.bloqueados)} IP(s) bloqueados no firewall.\n\n"
                "Sim = sair e MANTER os bloqueios ativos\n"
                "Não = restaurar o firewall antes de sair\n"
                "Cancelar = voltar ao programa"
            )
            if resposta is None:
                return
            if resposta is False:
                self.restore_firewall()

        self.root.destroy()


# =====================================================
# START
# =====================================================

if __name__ == "__main__":
    root = tk.Tk()
    app = SecurityApp(root)
    root.mainloop()
