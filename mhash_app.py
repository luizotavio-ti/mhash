import hashlib
import json
import math
import os
import queue
import string
import sys
import threading
import time
import unicodedata
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import ttk, messagebox, filedialog

try:
    # Opcional: só é usada para N acima de 2^20 (limite do hashlib.scrypt).
    # Para os mesmos parâmetros, a saída é idêntica à do hashlib.
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt as _ScryptExterno
except Exception:
    _ScryptExterno = None

APP_NAME = "mhash"

MAIUSCULAS = string.ascii_uppercase
MINUSCULAS = string.ascii_lowercase
NUMEROS = string.digits
ESPECIAIS = "!@#$%&*()-_+=?"  # NÃO ALTERAR

DEFAULT_LENGTH = 32

# Tamanhos mínimos das entradas
MIN_SENHA = 4
MIN_SALT = 3
MIN_TAMANHO = 4

# ---------------------------------------------------------------------------
# Parâmetros do scrypt
# ---------------------------------------------------------------------------
# Chave derivada de 256 bits (32 bytes), que alimenta o SHAKE-256.
SCRYPT_DKLEN = 32

# N = 2 ** n_exp. Memória aproximada = 128 * N * r bytes.
# NÃO ALTERAR: mudar qualquer valor muda a saída gerada.
NIVEIS = {
    1: {"rotulo": "Básico", "n_exp": 16, "r": 8, "p": 1},   #  64 MiB
    2: {"rotulo": "Padrão", "n_exp": 17, "r": 8, "p": 1},   # 128 MiB
    3: {"rotulo": "Forte", "n_exp": 18, "r": 8, "p": 1},    # 256 MiB
    4: {"rotulo": "Máximo", "n_exp": 19, "r": 8, "p": 1},   # 512 MiB
}
NIVEL_PADRAO = 2

# N personalizado (configurações avançadas): começa logo acima do nível
# "Máximo" e usa o mesmo r e p dele. Acima de 2^20 o hashlib não aceita
# (maxmem é limitado a INT_MAX), então o cálculo passa para a biblioteca
# opcional "cryptography".
_NIVEL_MAXIMO = NIVEIS[max(NIVEIS)]
N_EXP_PERSONALIZADO_MIN = _NIVEL_MAXIMO["n_exp"] + 1      # 2^20 = 1 GiB
N_EXP_PERSONALIZADO_MAX = 22                              # 2^22 = 4 GiB
N_EXP_LIMITE_HASHLIB = 20
MAXMEM_HASHLIB = 2**31 - 1

# Ambiente de referência usado durante o desenvolvimento.
PYTHON_ESPERADO = (3, 13, 5)
UNICODE_ESPERADO = "15.1.0"
SHAKE256_ESPERADO = True
SCRYPT_ESPERADO = True

# ---------------------------------------------------------------------------
# Configurações (importar / exportar / sessão)
# ---------------------------------------------------------------------------
VERSAO_CONFIG = 1
ARQUIVO_SESSAO = "mhash_sessao.txt"

CONFIG_PADRAO = {
    "salt": "",
    "tamanho": DEFAULT_LENGTH,
    "complexidade": NIVEL_PADRAO,
    "n_personalizado": None,
    "caracteres_especiais": "",   # apenas os adicionais ao conjunto padrão
}


class EntradaInvalida(ValueError):
    """Erro de validação; `campo` indica qual campo deve receber o foco."""

    def __init__(self, mensagem: str, campo: str | None = None):
        super().__init__(mensagem)
        self.campo = campo


def caminho_recurso(nome: str) -> Path:
    """Funciona tanto no script quanto no EXE (PyInstaller --onefile)."""
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return base / nome


def caminho_dados() -> Path:
    """Arquivo de sessão. Fica fora da pasta temporária do PyInstaller."""
    base = (
        os.environ.get("APPDATA")
        or os.environ.get("XDG_CONFIG_HOME")
        or str(Path.home() / ".config")
    )
    return Path(base) / APP_NAME / ARQUIVO_SESSAO


def nome_nivel(nivel: int) -> str:
    return f"{nivel} – {NIVEIS[nivel]['rotulo']}"


def _para_inteiro(texto):
    """Converte para int ou devolve None."""
    try:
        return int(str(texto).strip())
    except ValueError:
        return None


def parametros_scrypt(nivel: int, n_exp: int | None = None):
    """Retorna (N, r, p). Com `n_exp`, usa o N personalizado."""
    if n_exp is not None:
        if (isinstance(n_exp, bool) or not isinstance(n_exp, int)
                or not N_EXP_PERSONALIZADO_MIN <= n_exp <= N_EXP_PERSONALIZADO_MAX):
            raise EntradaInvalida(
                "O expoente de N personalizado precisa ficar entre "
                f"{N_EXP_PERSONALIZADO_MIN} e {N_EXP_PERSONALIZADO_MAX}.",
                "n_exp",
            )
        return 2 ** n_exp, _NIVEL_MAXIMO["r"], _NIVEL_MAXIMO["p"]

    if isinstance(nivel, bool) or nivel not in NIVEIS:
        raise ValueError(f"Nível de complexidade inválido: {nivel!r}.")
    cfg = NIVEIS[nivel]
    return 2 ** cfg["n_exp"], cfg["r"], cfg["p"]


def memoria_mib(n: int, r: int) -> int:
    """Memória aproximada exigida pelo scrypt, em MiB."""
    return 128 * n * r // 2**20


def derivar_chave(senha: bytes, salt: bytes, n: int, r: int, p: int) -> bytes:
    """scrypt(senha, salt, N, r, p) com dklen = 32 bytes (256 bits)."""
    # O limite padrão do OpenSSL (32 MiB) é menor que o necessário, então
    # é preciso informar maxmem. Memória usada: 128*r*(N + p + 2) bytes.
    maxmem = 128 * r * (n + p + 2) + 2**20

    if maxmem <= MAXMEM_HASHLIB:
        try:
            return hashlib.scrypt(
                senha, salt=salt, n=n, r=r, p=p,
                maxmem=maxmem, dklen=SCRYPT_DKLEN,
            )
        except (ValueError, MemoryError) as exc:
            raise RuntimeError(
                "Falha ao executar o scrypt (provavelmente memória insuficiente "
                f"para este nível). Tente um nível menor.\nDetalhe: {exc}"
            ) from exc

    # N acima do que o hashlib aceita.
    if _ScryptExterno is None:
        raise RuntimeError(
            f"N acima de 2^{N_EXP_LIMITE_HASHLIB} exige a biblioteca "
            "'cryptography'.\nInstale com: pip install cryptography"
        )
    try:
        return _ScryptExterno(
            salt=salt, length=SCRYPT_DKLEN, n=n, r=r, p=p
        ).derive(senha)
    except Exception as exc:
        raise RuntimeError(
            "Falha ao executar o scrypt (provavelmente memória insuficiente "
            f"para este N). Tente um valor menor.\nDetalhe: {exc}"
        ) from exc


def _fluxo_de_bytes(entrada: bytes):
    """Gera bytes determinísticos (SHAKE-256) a partir da chave derivada."""
    pos, bloco = 0, 256
    while True:
        dados = hashlib.shake_256(entrada).digest(pos + bloco)
        yield from dados[pos:]
        pos += bloco


def _inteiro(fluxo, n: int) -> int:
    """Obtém um inteiro em [0, n), sem viés de módulo."""
    limite = 2**32 - (2**32 % n)
    while True:
        valor = int.from_bytes(bytes(next(fluxo) for _ in range(4)), "big")
        if valor < limite:
            return valor % n


def conjunto_especiais(extras: str) -> str:
    """
    Conjunto final de caracteres especiais: o padrão + os adicionais.

    Os adicionais são normalizados (NFC), deduplicados e ordenados, então a
    ordem em que são digitados não altera a saída. Espaços são ignorados.
    """
    extras = unicodedata.normalize("NFC", extras or "")
    adicionais = set()
    for ch in extras:
        if ch.isspace() or ch in ESPECIAIS:
            continue
        if ch in MAIUSCULAS + MINUSCULAS + NUMEROS:
            raise EntradaInvalida(
                f"'{ch}' é letra ou número e já faz parte da saída. "
                "Use apenas símbolos.",
                "especiais",
            )
        if unicodedata.category(ch)[0] in "CM":
            raise EntradaInvalida(
                "Há um caractere de controle ou um acento solto nos "
                "caracteres especiais.",
                "especiais",
            )
        adicionais.add(ch)
    return ESPECIAIS + "".join(sorted(adicionais))


def validar_entradas(texto: str, salt: str) -> None:
    """Senha com no mínimo MIN_SENHA e salt com no mínimo MIN_SALT caracteres."""
    texto = unicodedata.normalize("NFC", texto)
    salt = unicodedata.normalize("NFC", salt)

    if len(texto) < MIN_SENHA:
        raise EntradaInvalida(
            f"A senha precisa ter no mínimo {MIN_SENHA} caracteres.", "senha"
        )
    if not texto.strip():
        raise EntradaInvalida(
            "A senha não pode ser formada apenas por espaços.", "senha"
        )
    if len(salt) < MIN_SALT:
        raise EntradaInvalida(
            f"O salt precisa ter no mínimo {MIN_SALT} caracteres.", "salt"
        )
    if not salt.strip():
        raise EntradaInvalida(
            "O salt não pode ser formado apenas por espaços.", "salt"
        )


def gerar_hash(texto: str, salt: str, tamanho: int,
               nivel: int = NIVEL_PADRAO, especiais: str = ESPECIAIS,
               n_exp: int | None = None) -> str:
    """
    Retorna uma saída determinística de tamanho definido, contendo ao menos
    uma maiúscula, uma minúscula, um número e um caractere especial.

    chave = scrypt(texto, salt, N, r, p, dklen=32)
    saída = SHAKE-256(chave) -> mapeada para o alfabeto

    `especiais` é o conjunto final de especiais (veja conjunto_especiais).
    `n_exp`, quando informado, substitui o nível por N = 2 ** n_exp.
    """
    if not isinstance(texto, str):
        raise TypeError("A entrada precisa ser um texto.")
    if not isinstance(salt, str):
        raise TypeError("O salt precisa ser um texto.")
    if not isinstance(tamanho, int) or isinstance(tamanho, bool):
        raise TypeError("O tamanho precisa ser um número inteiro.")
    validar_entradas(texto, salt)
    if tamanho < MIN_TAMANHO:
        raise EntradaInvalida(f"O tamanho mínimo é {MIN_TAMANHO}.", "tamanho")
    if not especiais:
        raise ValueError("O conjunto de caracteres especiais não pode ser vazio.")

    n, r, p = parametros_scrypt(nivel, n_exp)

    texto = unicodedata.normalize("NFC", texto)
    salt = unicodedata.normalize("NFC", salt)

    chave = derivar_chave(texto.encode("utf-8"), salt.encode("utf-8"), n, r, p)

    grupos = [MAIUSCULAS, MINUSCULAS, NUMEROS, especiais]
    alfabeto = "".join(grupos)
    fluxo = _fluxo_de_bytes(chave)

    chars = [grupo[_inteiro(fluxo, len(grupo))] for grupo in grupos]
    chars += [
        alfabeto[_inteiro(fluxo, len(alfabeto))]
        for _ in range(tamanho - 4)
    ]

    for i in range(len(chars) - 1, 0, -1):
        j = _inteiro(fluxo, i + 1)
        chars[i], chars[j] = chars[j], chars[i]

    return "".join(chars)


def verificar_ambiente() -> None:
    """Confere os requisitos do ambiente de referência."""
    python_atual = sys.version_info[:3]
    unicode_atual = unicodedata.unidata_version
    shake256_atual = hasattr(hashlib, "shake_256")
    scrypt_atual = hasattr(hashlib, "scrypt")

    divergencias = []
    if python_atual != PYTHON_ESPERADO:
        divergencias.append(
            f"Python esperado {PYTHON_ESPERADO}, encontrado {python_atual}"
        )
    if unicode_atual != UNICODE_ESPERADO:
        divergencias.append(
            f"Unicode esperado {UNICODE_ESPERADO}, encontrado {unicode_atual}"
        )
    if shake256_atual != SHAKE256_ESPERADO:
        divergencias.append("Disponibilidade do SHAKE-256 divergente")
    if scrypt_atual != SCRYPT_ESPERADO:
        divergencias.append("Disponibilidade do scrypt divergente")

    if divergencias:
        raise RuntimeError("Ambiente incompatível:\n" + "\n".join(divergencias))


# ---------------------------------------------------------------------------
# Validação das configurações (usada na importação e na sessão salva)
# ---------------------------------------------------------------------------
def _eh_inteiro(valor) -> bool:
    return isinstance(valor, int) and not isinstance(valor, bool)


def _val_salt(valor):
    if not isinstance(valor, str):
        raise ValueError("salt: precisa ser um texto.")
    return valor


def _val_tamanho(valor):
    if not _eh_inteiro(valor):
        raise ValueError("tamanho: precisa ser um número inteiro.")
    if valor < MIN_TAMANHO:
        raise ValueError(f"tamanho: o mínimo é {MIN_TAMANHO}.")
    return valor


def _val_complexidade(valor):
    if not _eh_inteiro(valor) or valor not in NIVEIS:
        raise ValueError(
            f"complexidade: precisa ser um número de 1 a {len(NIVEIS)}."
        )
    return valor


def _val_n_personalizado(valor):
    if valor is None:
        return None
    if (not _eh_inteiro(valor)
            or not N_EXP_PERSONALIZADO_MIN <= valor <= N_EXP_PERSONALIZADO_MAX):
        raise ValueError(
            "n_personalizado: precisa ser vazio (null) ou um inteiro entre "
            f"{N_EXP_PERSONALIZADO_MIN} e {N_EXP_PERSONALIZADO_MAX}."
        )
    return valor


def _val_especiais(valor):
    if not isinstance(valor, str):
        raise ValueError("caracteres_especiais: precisa ser um texto.")
    try:
        conjunto_especiais(valor)
    except ValueError as exc:
        raise ValueError(f"caracteres_especiais: {exc}") from exc
    return valor


_VALIDADORES = {
    "salt": _val_salt,
    "tamanho": _val_tamanho,
    "complexidade": _val_complexidade,
    "n_personalizado": _val_n_personalizado,
    "caracteres_especiais": _val_especiais,
}
_OBRIGATORIOS = ("salt", "tamanho", "complexidade", "caracteres_especiais")


def validar_config(dados) -> dict:
    """Validação estrita (importação): tudo ou nada."""
    if not isinstance(dados, dict):
        raise ValueError("O arquivo não contém um conjunto de configurações.")
    faltando = [k for k in _OBRIGATORIOS if k not in dados]
    if faltando:
        raise ValueError("Campos ausentes: " + ", ".join(faltando))
    cfg = dict(CONFIG_PADRAO)
    for chave, validador in _VALIDADORES.items():
        if chave in dados:
            cfg[chave] = validador(dados[chave])
    return cfg


def config_tolerante(dados) -> dict:
    """Validação campo a campo (sessão): o que for inválido vira o padrão."""
    cfg = dict(CONFIG_PADRAO)
    if isinstance(dados, dict):
        for chave, validador in _VALIDADORES.items():
            if chave in dados:
                try:
                    cfg[chave] = validador(dados[chave])
                except ValueError:
                    pass
    return cfg


def ler_sessao():
    """Retorna (manter_sessao, dados). Qualquer problema vira o padrão."""
    try:
        bruto = json.loads(caminho_dados().read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return False, dict(CONFIG_PADRAO)
    if not isinstance(bruto, dict) or bruto.get("manter_sessao") is not True:
        return False, dict(CONFIG_PADRAO)
    return True, config_tolerante(bruto.get("dados"))


def gravar_sessao(manter: bool, dados: dict) -> None:
    """Grava a preferência; os dados só são gravados se `manter` for True."""
    caminho = caminho_dados()
    caminho.parent.mkdir(parents=True, exist_ok=True)

    conteudo = {"versao": VERSAO_CONFIG, "manter_sessao": bool(manter)}
    if manter:
        conteudo["dados"] = dados

    temporario = caminho.with_suffix(".tmp")
    temporario.write_text(
        json.dumps(conteudo, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    try:
        os.chmod(temporario, 0o600)
    except OSError:
        pass
    os.replace(temporario, caminho)


def _misturar(cor_a: str, cor_b: str, t: float) -> str:
    """Interpola duas cores hexadecimais (#rrggbb); t em [0, 1]."""
    a = [int(cor_a[i:i + 2], 16) for i in (1, 3, 5)]
    b = [int(cor_b[i:i + 2], 16) for i in (1, 3, 5)]
    mix = [round(x + (y - x) * t) for x, y in zip(a, b)]
    return "#{:02x}{:02x}{:02x}".format(*mix)


def _segundos(valor: float) -> str:
    return f"{valor:.1f}".replace(".", ",") + " s"


class MHashApp:
    BG = "#11110F"
    PANEL = "#1C1B19"
    FG = "#EFEEEC"
    MUTED = "#A1A1A1"
    ACCENT = "#404040"
    ACCENT2 = "#2f6fed"
    ERRO = "#e5736d"

    LARGURA = 820
    ALTURA_BASE = 640

    def __init__(self, root):
        self.root = root
        # Fica oculta até estar montada e centralizada (evita "pulo" visual).
        self.root.withdraw()
        self.root.title("mhash")
        self.root.minsize(800, 620)
        self.root.configure(bg=self.BG)

        self._busy = False
        self._fila = None
        self._inicio = 0.0
        self._passo = 0
        self._rotulo_em_uso = ""
        self._adv_aberto = False

        self.keep_session_var = tk.BooleanVar(value=False)

        self._create_menu()
        self._set_icon()
        self._configure_style()
        self._build_interface()

        manter, dados = ler_sessao()
        self.keep_session_var.set(manter)
        if manter:
            self._aplicar_config(dados)

        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self._mostrar_centralizado()

    # ------------------------------------------------------------------
    # Janela: tamanho e posição
    # ------------------------------------------------------------------
    def _ajustar_altura(self):
        """Ajusta a altura ao conteúdo (necessário ao expandir o painel)."""
        self.root.update_idletasks()
        necessaria = self.root.winfo_reqheight()
        limite = self.root.winfo_screenheight() - 80

        largura = self.root.winfo_width()
        if largura <= 1:  # janela ainda oculta
            largura = self.LARGURA
        altura = min(max(self.ALTURA_BASE, necessaria), limite)

        self.root.minsize(800, min(max(620, necessaria), limite))
        self.root.geometry(f"{largura}x{altura}")
        return largura, altura

    def _mostrar_centralizado(self):
        largura, altura = self._ajustar_altura()
        x = max(0, (self.root.winfo_screenwidth() - largura) // 2)
        y = max(0, (self.root.winfo_screenheight() - altura) // 2)
        self.root.geometry(f"{largura}x{altura}+{x}+{y}")
        self.root.deiconify()
        self.input_entry.focus_set()

    # ------------------------------------------------------------------
    # Menu
    # ------------------------------------------------------------------
    def _create_menu(self):
        menubar = tk.Menu(self.root)

        # Arquivo
        file_menu = tk.Menu(menubar, tearoff=0)

        settings_menu = tk.Menu(file_menu, tearoff=0)
        settings_menu.add_command(label="Importar", command=self._importar_config)
        settings_menu.add_command(label="Exportar", command=self._exportar_config)
        file_menu.add_cascade(label="Configurações", menu=settings_menu)

        file_menu.add_separator()
        file_menu.add_checkbutton(
            label="Manter dados da sessão",
            variable=self.keep_session_var,
            command=self._on_toggle_session,
        )

        file_menu.add_separator()
        file_menu.add_command(label="Sair", command=self._on_close)

        menubar.add_cascade(label="Arquivo", menu=file_menu)

        # Ferramentas
        tools_menu = tk.Menu(menubar, tearoff=0)
        tools_menu.add_command(label="Resetar", command=self._resetar)
        menubar.add_cascade(label="Ferramentas", menu=tools_menu)

        # Sobre
        about_menu = tk.Menu(menubar, tearoff=0)
        about_menu.add_command(
            label="Documentação",
            command=self._open_documentation
        )
        menubar.add_cascade(label="Sobre", menu=about_menu)

        self.root.configure(menu=menubar)

    def _open_documentation(self):
        webbrowser.open("https://github.com/luizotavio-ti/mhash/")

    # ------------------------------------------------------------------
    # Configurações: coletar, aplicar, resetar
    # ------------------------------------------------------------------
    def _coletar_config(self, estrito: bool = False) -> dict:
        """
        Lê as configurações atuais da tela.
        estrito=True (exportação): levanta ValueError se algo for inválido.
        estrito=False (sessão): valores inválidos viram o padrão ao recarregar.
        """
        tamanho = _para_inteiro(self.length_var.get())
        if tamanho is None:
            if estrito:
                raise ValueError("Informe um tamanho válido (número inteiro).")
            tamanho = DEFAULT_LENGTH
        if estrito and tamanho < MIN_TAMANHO:
            raise ValueError(f"O tamanho mínimo da saída é {MIN_TAMANHO}.")

        n_personalizado = None
        if self.custom_n_var.get():
            n_exp = _para_inteiro(self.custom_exp_var.get())
            if n_exp is not None and (
                N_EXP_PERSONALIZADO_MIN <= n_exp <= N_EXP_PERSONALIZADO_MAX
            ):
                n_personalizado = n_exp
            elif estrito:
                raise ValueError(
                    "Informe um expoente de N entre "
                    f"{N_EXP_PERSONALIZADO_MIN} e {N_EXP_PERSONALIZADO_MAX}."
                )

        extras = self.extras_var.get()
        if estrito:
            conjunto_especiais(extras)  # levanta se houver caractere inválido

        return {
            "salt": self.salt_var.get(),
            "tamanho": tamanho,
            "complexidade": self._nivel_atual(),
            "n_personalizado": n_personalizado,
            "caracteres_especiais": extras,
        }

    def _aplicar_config(self, cfg: dict):
        """Aplica uma configuração já validada nos campos (senha não é tocada)."""
        n_pers = cfg["n_personalizado"]

        self.salt_var.set(cfg["salt"])
        self.length_var.set(str(cfg["tamanho"]))
        self.extras_var.set(cfg["caracteres_especiais"])
        self.level_var.set(float(cfg["complexidade"]))
        self.custom_exp_var.set(
            str(n_pers if n_pers is not None else N_EXP_PERSONALIZADO_MIN)
        )
        self.custom_n_var.set(n_pers is not None)
        self._refresh_complexidade()

        if cfg["caracteres_especiais"].strip() or n_pers is not None:
            self._toggle_avancado(True)

    def _resetar(self):
        """Volta tudo ao padrão (inclui especiais, N personalizado e senha)."""
        if self._busy:
            return

        self.input_var.set("")
        self._aplicar_config(CONFIG_PADRAO)
        self._toggle_avancado(False)

        for show_var, entry, botao in (
            (self.show_var, self.input_entry, self.eye_button),
            (self.salt_show_var, self.salt_entry, self.salt_eye_button),
        ):
            show_var.set(False)
            entry.configure(show="•")
            self._draw_eye(botao, show_var)

        self._set_output("")
        self.status_var.set("Tudo restaurado para o padrão.")
        self.input_entry.focus_set()

    # ------------------------------------------------------------------
    # Importar / exportar
    # ------------------------------------------------------------------
    def _exportar_config(self):
        try:
            cfg = self._coletar_config(estrito=True)
        except ValueError as exc:
            messagebox.showerror("Exportar configurações", str(exc))
            return

        caminho = filedialog.asksaveasfilename(
            title="Exportar configurações",
            defaultextension=".txt",
            initialfile="mhash_config.txt",
            filetypes=[("Arquivo de texto", "*.txt")],
        )
        if not caminho:
            return

        conteudo = {"app": APP_NAME, "versao": VERSAO_CONFIG, **cfg}
        try:
            Path(caminho).write_text(
                json.dumps(conteudo, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
        except OSError as exc:
            messagebox.showerror(
                "Exportar configurações", f"Não foi possível salvar o arquivo:\n{exc}"
            )
            return

        self.status_var.set(
            f"Configurações exportadas para {Path(caminho).name} "
            "(o arquivo contém o salt em texto simples)."
        )

    def _importar_config(self):
        if self._busy:
            return

        caminho = filedialog.askopenfilename(
            title="Importar configurações",
            filetypes=[("Arquivo de texto", "*.txt"), ("Todos os arquivos", "*.*")],
        )
        if not caminho:
            return

        try:
            dados = json.loads(Path(caminho).read_text(encoding="utf-8-sig"))
            cfg = validar_config(dados)
        except OSError as exc:
            messagebox.showerror(
                "Importar configurações", f"Não foi possível ler o arquivo:\n{exc}"
            )
            return
        except (UnicodeDecodeError, json.JSONDecodeError):
            messagebox.showerror(
                "Importar configurações",
                "O arquivo não está no formato de configurações do mhash.",
            )
            return
        except ValueError as exc:
            messagebox.showerror(
                "Importar configurações", f"Configuração inválida:\n{exc}"
            )
            return

        self._aplicar_config(cfg)
        self.status_var.set(
            f"Configurações importadas de {Path(caminho).name}. A senha não é importada."
        )

    # ------------------------------------------------------------------
    # Sessão
    # ------------------------------------------------------------------
    def _salvar_sessao(self):
        gravar_sessao(self.keep_session_var.get(), self._coletar_config())

    def _on_toggle_session(self):
        try:
            self._salvar_sessao()
        except OSError as exc:
            self.keep_session_var.set(False)
            messagebox.showerror(
                "mhash", f"Não foi possível salvar a preferência:\n{exc}"
            )
            return

        if self.keep_session_var.get():
            self.status_var.set(
                "Os dados da sessão serão mantidos (exceto senha e saída)."
            )
        else:
            self.status_var.set("Dados da sessão apagados.")

    def _on_close(self):
        try:
            self._salvar_sessao()
        except OSError:
            pass
        self.root.destroy()

    # ------------------------------------------------------------------
    # Widgets auxiliares
    # ------------------------------------------------------------------
    def _padded_entry(self, parent, textvariable, font, show=None, width=None,
                      padx=12, pady=10, placeholder=None, **kwargs):
        panel = self.PANEL
        border = "#404040"
        focus = self.ACCENT

        box = tk.Frame(
            parent, bg=panel,
            highlightthickness=1,
            highlightbackground=border,
            highlightcolor=border,
        )
        entry = tk.Entry(
            box, textvariable=textvariable,
            bg=panel, fg=self.FG, insertbackground=self.FG,
            disabledbackground=panel, disabledforeground=self.MUTED,
            relief="flat", bd=0, highlightthickness=0,
            font=font, show=show, width=width,
            **kwargs
        )
        entry.pack(fill="x", expand=True, padx=padx, pady=pady)

        entry.bind("<FocusIn>", lambda _e: box.configure(highlightbackground=focus))
        entry.bind("<FocusOut>", lambda _e: box.configure(highlightbackground=border))
        # clicar na área de padding também foca o campo
        box.bind("<Button-1>", lambda _e: entry.focus_set())

        if placeholder:
            # O texto-guia é um rótulo sobreposto: o campo nunca guarda o
            # placeholder como se fosse valor digitado.
            dica = tk.Label(
                box, text=placeholder, bg=panel, fg="#888888", font=font,
                bd=0, padx=0, pady=0, cursor="xterm",
            )
            dica.bind("<Button-1>", lambda _e: entry.focus_set())

            def atualizar_dica(*_):
                if textvariable.get():
                    dica.place_forget()
                else:
                    dica.place(x=padx + 1, rely=0.5, anchor="w")

            textvariable.trace_add("write", atualizar_dica)
            atualizar_dica()

        return box, entry

    @staticmethod
    def _validate_length(value):
        return (value.isascii() and value.isdigit()) or value == ""

    def _set_icon(self):
        try:
            self.icon_image = tk.PhotoImage(file=str(caminho_recurso("mhash.png")))
            self.root.iconphoto(True, self.icon_image)
        except tk.TclError:
            pass

    def _configure_style(self):
        self.style = style = ttk.Style()
        style.theme_use("clam")
        style.configure(
            "Mhash.TButton",
            background="#2f6fed",
            foreground="#ffffff",
            borderwidth=0,
            padding=(14, 9),
            font=("Segoe UI", 10, "bold"),
        )
        style.map("Mhash.TButton", background=[("active", "#245bd0")])
        # Estado "carregando": a cor é animada em _animar().
        style.configure(
            "Loading.TButton",
            background="#2f6fed",
            foreground="#ffffff",
            borderwidth=0,
            padding=(14, 9),
            font=("Segoe UI", 10, "bold"),
        )
        style.configure(
            "Copy.TButton",
            background="#2b2b29",
            foreground="#efeeec",
            borderwidth=0,
            padding=(12, 8),
            font=("Segoe UI", 9, "bold"),
        )
        style.map("Copy.TButton", background=[("active", "#404040")])
        style.configure(
            "Mhash.Horizontal.TScale",
            background=self.ACCENT,
            troughcolor=self.PANEL,
            bordercolor="#404040",
            lightcolor=self.ACCENT2,
            darkcolor=self.ACCENT2,
        )
        style.map(
            "Mhash.Horizontal.TScale",
            background=[("disabled", "#2f6fed"), ("active", "#404040")],
        )

    def _build_interface(self):
        bg = self.BG
        fg = self.FG
        muted = self.MUTED
        panel = self.PANEL

        self._vcmd_digitos = (self.root.register(self._validate_length), "%P")

        outer = tk.Frame(self.root, bg=bg, padx=26, pady=20)
        outer.pack(fill="both", expand=True)

        header = tk.Frame(outer, bg=bg)
        header.pack(fill="x", pady=(0, 16))

        tk.Label(
            header, text="mhash", bg=bg, fg=fg,
            font=("Segoe UI", 23, "bold")
        ).pack(anchor="w")
        tk.Label(
            header, text="Gerador determinístico de senhas",
            bg=bg, fg=muted, font=("Segoe UI", 9)
        ).pack(anchor="w", pady=(2, 0))

        # --- Senha de entrada -------------------------------------------
        tk.Label(
            outer, text="Senha", bg=bg, fg=fg,
            font=("Segoe UI", 10, "bold")
        ).pack(anchor="w")

        input_row = tk.Frame(outer, bg=bg)
        input_row.pack(fill="x", pady=(7, 14))

        self.input_var = tk.StringVar()
        input_box, self.input_entry = self._padded_entry(
            input_row, self.input_var, font=("Segoe UI", 11), show="•",
            placeholder="Digite sua senha..."
        )
        input_box.pack(side="left", fill="x", expand=True, padx=(0, 8))

        self.show_var = tk.BooleanVar(value=False)

        self._load_eye_images()

        self.eye_button = self._create_eye_button(
            input_row, self.show_var, self.input_entry
        )

        # --- Salt -------------------------------------------------------
        tk.Label(
            outer, text="Salt", bg=bg, fg=fg,
            font=("Segoe UI", 10, "bold")
        ).pack(anchor="w")

        self.salt_var = tk.StringVar()

        salt_row = tk.Frame(outer, bg=bg)
        salt_row.pack(fill="x", pady=(7, 14))

        salt_box, self.salt_entry = self._padded_entry(
            salt_row, self.salt_var, font=("Segoe UI", 11), show="•",
            placeholder="Digite seu salt..."
        )
        salt_box.pack(side="left", fill="x", expand=True, padx=(0, 8))

        self.salt_show_var = tk.BooleanVar(value=False)

        self.salt_eye_button = self._create_eye_button(
            salt_row, self.salt_show_var, self.salt_entry
        )

        # --- Tamanho + complexidade (lado a lado) -----------------------
        options_row = tk.Frame(outer, bg=bg)
        options_row.pack(fill="x", pady=(0, 16))

        length_col = tk.Frame(options_row, bg=bg)
        length_col.pack(side="left", anchor="n", padx=(0, 28))

        tk.Label(
            length_col, text="Tamanho da saída", bg=bg, fg=fg,
            font=("Segoe UI", 10, "bold")
        ).pack(anchor="w")

        self.length_var = tk.StringVar(value=str(DEFAULT_LENGTH))

        length_box, self.length_entry = self._padded_entry(
            length_col,
            self.length_var,
            font=("Segoe UI", 11),
            width=12,
            validate="key",
            validatecommand=self._vcmd_digitos
        )

        length_box.pack(anchor="w", pady=(7, 0))

        level_col = tk.Frame(options_row, bg=bg)
        level_col.pack(side="left", fill="x", expand=True, anchor="n")

        tk.Label(
            level_col, text="Complexidade de processamento", bg=bg, fg=fg,
            font=("Segoe UI", 10, "bold")
        ).pack(anchor="w")

        self.level_var = tk.DoubleVar(value=float(NIVEL_PADRAO))
        self.level_scale = ttk.Scale(
            level_col, from_=1, to=len(NIVEIS), orient="horizontal",
            variable=self.level_var, style="Mhash.Horizontal.TScale",
            command=self._on_level_change,
        )
        self.level_scale.pack(fill="x", pady=(10, 0))

        ticks = tk.Frame(level_col, bg=bg, height=18)
        ticks.pack(fill="x", pady=(4, 0))
        self.tick_labels = {}
        total = len(NIVEIS)
        for nivel, cfg in NIVEIS.items():
            lbl = tk.Label(
                ticks, text=cfg["rotulo"], bg=bg, fg=muted,
                font=("Segoe UI", 8), cursor="hand2",
            )
            ancora = "w" if nivel == 1 else "e" if nivel == total else "center"
            lbl.place(relx=(nivel - 1) / (total - 1), rely=0.5, anchor=ancora)
            lbl.bind("<Button-1>", lambda _e, v=nivel: self._set_level(v))
            self.tick_labels[nivel] = lbl

        self.level_info_var = tk.StringVar()
        tk.Label(
            level_col, textvariable=self.level_info_var, bg=bg, fg=muted,
            font=("Segoe UI", 9), anchor="w", justify="left",
        ).pack(anchor="w", pady=(6, 0))

        # --- Configurações avançadas (expansível) -----------------------
        self.adv_toggle = tk.Label(
            outer, text="▶  Configurações avançadas", bg=bg, fg=fg,
            font=("Segoe UI", 10, "bold"), cursor="hand2",
        )
        self.adv_toggle.pack(anchor="w", pady=(0, 12))
        self.adv_toggle.bind("<Button-1>", lambda _e: self._toggle_avancado())

        # O painel só é exibido ao expandir (ver _toggle_avancado).
        self.adv_frame = tk.Frame(
            outer, bg=bg, padx=16, pady=12,
            highlightthickness=1, highlightbackground="#2b2b29",
        )

        # Duas colunas lado a lado, para o painel ocupar pouca altura.
        col_esp = tk.Frame(self.adv_frame, bg=bg)
        col_esp.pack(side="left", fill="x", expand=True, anchor="n", padx=(0, 24))
        col_n = tk.Frame(self.adv_frame, bg=bg)
        col_n.pack(side="left", anchor="n")

        # a) Caracteres especiais adicionais
        tk.Label(
            col_esp, text="Caracteres especiais adicionais", bg=bg, fg=fg,
            font=("Segoe UI", 10, "bold")
        ).pack(anchor="w")

        self.extras_var = tk.StringVar()
        extras_box, self.extras_entry = self._padded_entry(
            col_esp, self.extras_var, font=("Segoe UI", 11),
            placeholder="Ex.: ~ § €"
        )
        extras_box.pack(fill="x", pady=(7, 4))

        self.extras_info_var = tk.StringVar()
        self.extras_info = tk.Label(
            col_esp, textvariable=self.extras_info_var, bg=bg, fg=muted,
            font=("Segoe UI", 8), anchor="w", justify="left", wraplength=360,
        )
        self.extras_info.pack(anchor="w")
        self.extras_var.trace_add(
            "write", lambda *_: self._atualizar_resumo_especiais()
        )

        # b) Complexidade: N acima do máximo
        tk.Label(
            col_n, text="Complexidade além do máximo", bg=bg, fg=fg,
            font=("Segoe UI", 10, "bold")
        ).pack(anchor="w")

        custom_row = tk.Frame(col_n, bg=bg)
        custom_row.pack(fill="x", pady=(7, 0))

        self.custom_n_var = tk.BooleanVar(value=False)
        self.custom_n_check = tk.Checkbutton(
            custom_row, text="Usar N personalizado:",
            variable=self.custom_n_var, command=self._refresh_complexidade,
            bg=bg, fg=fg, selectcolor=panel,
            activebackground=bg, activeforeground=fg,
            disabledforeground=muted, font=("Segoe UI", 10),
            highlightthickness=0, bd=0, cursor="hand2",
        )
        self.custom_n_check.pack(side="left")

        tk.Label(
            custom_row, text="N = 2^", bg=bg, fg=muted, font=("Segoe UI", 10)
        ).pack(side="left", padx=(8, 4))

        self.custom_exp_var = tk.StringVar(value=str(N_EXP_PERSONALIZADO_MIN))
        self.custom_exp_spin = tk.Spinbox(
            custom_row, from_=N_EXP_PERSONALIZADO_MIN, to=N_EXP_PERSONALIZADO_MAX,
            width=4, textvariable=self.custom_exp_var, justify="center",
            validate="key", validatecommand=self._vcmd_digitos,
            bg=panel, fg=fg, insertbackground=fg,
            buttonbackground="#2b2b29",
            disabledbackground=panel, disabledforeground=muted,
            relief="flat", font=("Segoe UI", 11),
            highlightthickness=1, highlightbackground="#404040",
            highlightcolor="#404040",
        )
        self.custom_exp_spin.pack(side="left")
        self.custom_exp_var.trace_add(
            "write", lambda *_: self._refresh_complexidade()
        )

        if _ScryptExterno is None:
            nota = (
                f"Acima de {N_EXP_LIMITE_HASHLIB} é preciso instalar a "
                "biblioteca 'cryptography' (pip install cryptography)."
            )
        else:
            nota = (
                f"Acima de {N_EXP_LIMITE_HASHLIB} o cálculo usa a biblioteca "
                "'cryptography'. A memória indicada precisa estar livre."
            )
        tk.Label(
            col_n, text=nota, bg=bg, fg=muted, font=("Segoe UI", 8),
            anchor="w", justify="left", wraplength=300,
        ).pack(anchor="w", pady=(6, 0))

        # --- Botão gerar ------------------------------------------------
        self.generate_button = ttk.Button(
            outer, text="Gerar", style="Mhash.TButton",
            command=self._generate
        )
        self.generate_button.pack(fill="x", pady=(0, 18))

        # --- Resultado --------------------------------------------------
        tk.Label(
            outer, text="Resultado", bg=bg, fg=fg,
            font=("Segoe UI", 10, "bold")
        ).pack(anchor="w")

        result_row = tk.Frame(outer, bg=bg)
        result_row.pack(fill="both", expand=True, pady=(7, 0))

        self.output = tk.Text(
            result_row, height=3, wrap="word",
            bg=panel, fg=fg, insertbackground=fg,
            relief="flat", font=("Consolas", 10),
            padx=10, pady=9, bd=0
        )
        self.output.pack(side="left", fill="both", expand=True, padx=(0, 9))
        self.output.configure(state="disabled")

        self.copy_button = ttk.Button(
            result_row, text="Copiar", style="Copy.TButton",
            command=self._copy
        )
        self.copy_button.pack(side="right", anchor="n")

        self.status_var = tk.StringVar(value="Pronto")
        tk.Label(
            outer, textvariable=self.status_var, bg=bg, fg=muted,
            font=("Segoe UI", 8)
        ).pack(anchor="w", pady=(10, 0))

        self._update_level_info(self._nivel_atual())
        self._atualizar_resumo_especiais()
        self._aplicar_estado_avancado()

        self.root.bind("<Return>", lambda _event: self._generate())
        self.root.bind("<Control-c>", lambda _event: self._copy())

    # ------------------------------------------------------------------
    # Configurações avançadas
    # ------------------------------------------------------------------
    def _toggle_avancado(self, expandir=None):
        if expandir is None:
            expandir = not self._adv_aberto
        if expandir == self._adv_aberto:
            return
        self._adv_aberto = expandir

        if expandir:
            self.adv_frame.pack(fill="x", pady=(0, 16), after=self.adv_toggle)
        else:
            self.adv_frame.pack_forget()

        seta = "▼" if expandir else "▶"
        self.adv_toggle.configure(text=f"{seta}  Configurações avançadas")
        self._ajustar_altura()

    def _atualizar_resumo_especiais(self):
        try:
            conjunto = conjunto_especiais(self.extras_var.get())
        except EntradaInvalida as exc:
            self.extras_info_var.set(str(exc))
            self.extras_info.configure(fg=self.ERRO)
        else:
            self.extras_info_var.set(
                f"Conjunto ativo ({len(conjunto)}): {conjunto}"
            )
            self.extras_info.configure(fg=self.MUTED)

    def _aplicar_estado_avancado(self):
        """Habilita/desabilita controles conforme ocupado e N personalizado."""
        ocupado = self._busy
        custom = self.custom_n_var.get()

        self.extras_entry.configure(state="disabled" if ocupado else "normal")
        self.custom_n_check.configure(state="disabled" if ocupado else "normal")
        self.custom_exp_spin.configure(
            state="normal" if (custom and not ocupado) else "disabled"
        )
        # Com N personalizado ativo, o controle deslizante fica inativo.
        if ocupado or custom:
            self.level_scale.state(["disabled"])
        else:
            self.level_scale.state(["!disabled"])

    def _refresh_complexidade(self):
        self._aplicar_estado_avancado()
        self._update_level_info(self._nivel_atual())

    def _resumo_personalizado(self) -> str:
        n_exp = _para_inteiro(self.custom_exp_var.get())
        if n_exp is None or not (
            N_EXP_PERSONALIZADO_MIN <= n_exp <= N_EXP_PERSONALIZADO_MAX
        ):
            return (
                "Informe um expoente de N entre "
                f"{N_EXP_PERSONALIZADO_MIN} e {N_EXP_PERSONALIZADO_MAX}."
            )
        n, r, p = parametros_scrypt(self._nivel_atual(), n_exp)
        return (
            f"Personalizado   ·   N = 2^{n_exp}   ·   r = {r}   ·   "
            f"p = {p}   ·   ~{memoria_mib(n, r)} MiB de memória"
        )

    # ------------------------------------------------------------------
    # Seletor de complexidade
    # ------------------------------------------------------------------
    def _nivel_atual(self) -> int:
        return round(self.level_var.get())

    def _set_level(self, nivel: int):
        if self._busy or self.custom_n_var.get():
            return
        self.level_var.set(float(nivel))
        self._on_level_change(nivel)

    def _on_level_change(self, valor=None):
        """Faz a barra 'encaixar' nos níveis inteiros e atualiza o resumo."""
        nivel = round(float(valor)) if valor is not None else self._nivel_atual()
        nivel = max(1, min(len(NIVEIS), nivel))
        if self.level_var.get() != nivel:
            self.level_var.set(float(nivel))
        self._update_level_info(nivel)

    def _update_level_info(self, nivel: int):
        custom = self.custom_n_var.get()

        if custom:
            self.level_info_var.set(self._resumo_personalizado())
        else:
            n, r, p = parametros_scrypt(nivel)
            expoente = NIVEIS[nivel]["n_exp"]
            self.level_info_var.set(
                f"{nome_nivel(nivel)}   ·   N = 2^{expoente}   ·   r = {r}   ·   "
                f"p = {p}   ·   ~{memoria_mib(n, r)} MiB de memória"
            )

        for k, lbl in self.tick_labels.items():
            ativo = (k == nivel) and not custom
            lbl.configure(
                fg=self.FG if ativo else self.MUTED,
                font=("Segoe UI", 8, "bold") if ativo else ("Segoe UI", 8),
            )

    # ------------------------------------------------------------------
    # Olho (mostrar/ocultar senha)
    # ------------------------------------------------------------------
    def _load_eye_images(self):
        self.eye_images = {}
        for estado, nome in (("show", "eye-show.png"), ("hide", "eye-hide.png")):
            try:
                self.eye_images[estado] = tk.PhotoImage(file=str(caminho_recurso(nome)))
            except tk.TclError:
                self.eye_images[estado] = None

    def _draw_eye(self, button, show_var):
        estado = "show" if show_var.get() else "hide"
        img = self.eye_images.get(estado)

        w = button.winfo_width()
        h = button.winfo_height()

        if w <= 1 or h <= 1:
            w, h = 42, 40

        button.delete("all")

        if img:
            button.create_image(w // 2, h // 2, image=img, anchor="center")
        else:
            button.create_text(
                w // 2, h // 2,
                fill="#EFEEEC",
                font=("Segoe UI", 8, "bold"),
                text="Ocultar" if estado == "show" else "Ver",
            )

    def _create_eye_button(self, parent, show_var, entry):
        button = tk.Canvas(
            parent, width=42, height=1,
            bg="#2b2b29", highlightthickness=0, cursor="hand2"
        )
        button.pack(side="right", fill="y")

        button.bind(
            "<Button-1>",
            lambda _e: self._toggle_visibility(show_var, entry, button)
        )
        button.bind("<Enter>", lambda _e: button.configure(bg="#404040"))
        button.bind("<Leave>", lambda _e: button.configure(bg="#2b2b29"))
        button.bind("<Configure>", lambda _e: self._draw_eye(button, show_var))

        self._draw_eye(button, show_var)

        return button

    def _toggle_visibility(self, show_var, entry, button):
        visible = not show_var.get()
        show_var.set(visible)

        entry.configure(show="" if visible else "•")
        self._draw_eye(button, show_var)

    # ------------------------------------------------------------------
    # Geração (em segundo plano) + animação do botão
    # ------------------------------------------------------------------
    def _ler_tamanho(self) -> int:
        tamanho = _para_inteiro(self.length_var.get())
        if tamanho is None:
            raise EntradaInvalida(
                "O tamanho precisa ser um número inteiro.", "tamanho"
            )
        if tamanho < MIN_TAMANHO:
            raise EntradaInvalida(
                f"O tamanho mínimo da saída é {MIN_TAMANHO}.", "tamanho"
            )
        return tamanho

    def _ler_n_personalizado(self):
        """Retorna o expoente de N personalizado, ou None se estiver desligado."""
        if not self.custom_n_var.get():
            return None

        n_exp = _para_inteiro(self.custom_exp_var.get())
        parametros_scrypt(self._nivel_atual(), n_exp)  # valida a faixa

        if n_exp > N_EXP_LIMITE_HASHLIB and _ScryptExterno is None:
            raise EntradaInvalida(
                f"N acima de 2^{N_EXP_LIMITE_HASHLIB} exige a biblioteca "
                "'cryptography'.\nInstale com: pip install cryptography",
                "n_exp",
            )
        return n_exp

    def _mostrar_erro_entrada(self, erro: EntradaInvalida):
        messagebox.showwarning("Entrada inválida", str(erro))

        campos = {
            "senha": self.input_entry,
            "salt": self.salt_entry,
            "tamanho": self.length_entry,
            "especiais": self.extras_entry,
            "n_exp": self.custom_exp_spin,
        }
        if erro.campo in ("especiais", "n_exp"):
            self._toggle_avancado(True)
        alvo = campos.get(erro.campo)
        if alvo is not None:
            alvo.focus_set()

    def _generate(self):
        if self._busy:
            return

        texto = self.input_var.get()
        salt = self.salt_var.get()

        try:
            validar_entradas(texto, salt)
            tamanho = self._ler_tamanho()
            especiais = conjunto_especiais(self.extras_var.get())
            n_exp = self._ler_n_personalizado()
        except EntradaInvalida as exc:
            self._mostrar_erro_entrada(exc)
            return

        nivel = self._nivel_atual()
        if n_exp is not None:
            self._rotulo_em_uso = f"personalizado, N = 2^{n_exp}"
        else:
            self._rotulo_em_uso = f"nível {nome_nivel(nivel)}"

        self._set_busy(True)
        self._fila = queue.Queue()
        threading.Thread(
            target=self._trabalhador,
            args=(self._fila, texto, salt, tamanho, nivel, especiais, n_exp),
            daemon=True,
        ).start()
        self._tick()

    @staticmethod
    def _trabalhador(fila, texto, salt, tamanho, nivel, especiais, n_exp):
        """Roda fora da thread da interface (o tkinter não é thread-safe)."""
        try:
            fila.put(("ok", gerar_hash(
                texto, salt, tamanho, nivel, especiais, n_exp
            )))
        except (ValueError, TypeError) as exc:
            fila.put(("entrada", str(exc)))
        except Exception as exc:
            fila.put(("erro", str(exc) or exc.__class__.__name__))

    def _tick(self):
        try:
            tipo, carga = self._fila.get_nowait()
        except queue.Empty:
            self._animar()
            self.root.after(90, self._tick)
            return

        decorrido = time.monotonic() - self._inicio
        self._set_busy(False)

        if tipo == "ok":
            self._set_output(carga)
            self.status_var.set(
                f"Saída gerada: {len(carga)} caracteres · {_segundos(decorrido)}"
            )
            if self.keep_session_var.get():
                try:
                    self._salvar_sessao()
                except OSError:
                    pass
        elif tipo == "entrada":
            self.status_var.set("Pronto")
            messagebox.showerror("Entrada inválida", carga)
        else:
            self.status_var.set("Pronto")
            messagebox.showerror("Erro", f"Não foi possível gerar a saída:\n{carga}")

    def _animar(self):
        passo = self._passo
        self._passo += 1

        pontos = 1 + (passo // 4) % 3
        self.generate_button.configure(
            text="Gerando" + "." * pontos + " " * (3 - pontos)
        )

        pulso = (math.sin(passo * 0.35) + 1) / 2
        cor = _misturar("#245bd0", "#5b93ff", pulso)
        self.style.map(
            "Loading.TButton",
            background=[("disabled", cor)],
            foreground=[("disabled", "#ffffff")],
        )

        decorrido = time.monotonic() - self._inicio
        self.status_var.set(
            f"Derivando chave com scrypt ({self._rotulo_em_uso}) "
            f"· {_segundos(decorrido)}"
        )

    def _set_busy(self, ocupado: bool):
        self._busy = ocupado
        estado_campo = "disabled" if ocupado else "normal"

        for entry in (self.input_entry, self.salt_entry, self.length_entry):
            entry.configure(state=estado_campo)
        self._aplicar_estado_avancado()

        if ocupado:
            self._inicio = time.monotonic()
            self._passo = 0
            self.generate_button.configure(style="Loading.TButton", text="Gerando.  ")
            self.generate_button.state(["disabled"])
            self._set_output("")
        else:
            self.generate_button.state(["!disabled"])
            self.generate_button.configure(style="Mhash.TButton", text="Gerar")

    def _set_output(self, texto: str):
        self.output.configure(state="normal")
        self.output.delete("1.0", "end")
        if texto:
            self.output.insert("1.0", texto)
        self.output.configure(state="disabled")

    def _copy(self):
        resultado = self.output.get("1.0", "end-1c")
        if not resultado:
            self.status_var.set("Nada para copiar.")
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(resultado)
        self.root.update()
        self.status_var.set("Resultado copiado para a área de transferência.")


def main():
    try:
        verificar_ambiente()
    except RuntimeError as exc:
        root = tk.Tk()
        root.withdraw()
        messagebox.showerror("Ambiente incompatível", str(exc))
        root.destroy()
        return

    root = tk.Tk()
    MHashApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()