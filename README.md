<h1>
  <img src="mhash.png" alt="mhash" width="55" align="center">
  mhash
</h1>

**mhash** (myhash) transforma senhas simples em senhas complexas, sem que você precise guardar a senha complexa.

Você lembra de uma senha simples, de um *salt* e das suas configurações. O mhash calcula, a cada uso, a mesma saída longa e complexa. Nada é armazenado: o resultado é **determinístico**, ou seja, as mesmas entradas e as mesmas configurações sempre geram exatamente a mesma saída.

Aplicação **portátil** (sem instalação), com interface gráfica e funcionamento 100% offline.

---

## Download

| Versão | Plataforma | Formato | Download |
|--------|------------|---------|----------|
| 1.0.0  | Windows    | `.exe` portátil (sem instalação) | [mhash-1.0.0.exe](https://github.com/luizotavio-ti/mhash/releases/tag/1.0.0) |

Distribuição por linha de comando e pacote `.deb` estão previstas para o futuro.

---

## Como usar

1. Digite a **senha** e o **salt**.
2. Escolha o **tamanho** da saída e a **complexidade**.
3. Clique em **Gerar** (ou pressione `Enter`).
4. Clique em **Copiar** (ou `Ctrl+C`) e use o resultado onde precisar.

Na próxima vez, basta repetir a senha, o salt e as mesmas configurações para obter o mesmo resultado.

> **Dica:** o salt funciona bem como identificador do serviço (por exemplo, `meu-banco`). Assim, uma mesma senha simples gera saídas completamente diferentes para cada serviço.

---

## Campos da aplicação

| Campo | Regra | Descrição |
|-------|-------|-----------|
| **Senha** | mínimo de 4 caracteres | A senha simples que você vai lembrar. Nunca é salva em disco. |
| **Salt** | mínimo de 3 caracteres | Texto adicional que personaliza a saída. Campos vazios ou só com espaços são recusados. |
| **Tamanho da saída** | mínimo de 4 | Quantidade de caracteres do resultado. Não há limite máximo (veja os [cuidados](#cuidados)). |
| **Complexidade de processamento** | níveis 1 a 4 | Custo computacional da derivação da chave (parâmetro `N` do scrypt). Quanto maior, mais lento e mais caro de atacar. |
| **Configurações avançadas** | opcional | Painel expansível, descrito abaixo. |
| **Resultado** | somente leitura | A saída gerada, com botão **Copiar**. |

### Níveis de complexidade

| Nível | Nome | N | Memória aproximada |
|-------|------|---|--------------------|
| 1 | Básico | 2^16 | 64 MiB |
| 2 | Padrão | 2^17 | 128 MiB |
| 3 | Forte | 2^18 | 256 MiB |
| 4 | Máximo | 2^19 | 512 MiB |

Todos usam `r = 8` e `p = 1`.

### Configurações avançadas

- **Caracteres especiais adicionais:** caracteres extras que você quer que possam aparecer na saída, somados ao conjunto padrão `!@#$%&*()-_+=?`. A ordem em que você digita não importa, repetidos são ignorados e espaços também. Letras e números não são aceitos aqui.
- **N personalizado:** permite ir além do nível Máximo, com N entre 2^20 e 2^22 (1 a 4 GiB de memória). Enquanto estiver ativo, o controle deslizante fica desabilitado.
  - Até 2^20, o cálculo usa a biblioteca padrão do Python.
  - Acima de 2^20, é necessária a biblioteca opcional `cryptography` (`pip install cryptography`). Para os mesmos parâmetros, a saída é idêntica.

### Menus

| Menu | Opção | Função |
|------|-------|--------|
| Arquivo | Configurações → Exportar | Salva salt, tamanho, complexidade e caracteres especiais em um `.txt`. |
| Arquivo | Configurações → Importar | Carrega um `.txt` exportado e preenche os campos. |
| Arquivo | Manter dados da sessão | Se marcado, os campos (exceto senha e saída) são lembrados ao reabrir o app. |
| Arquivo | Sair | Fecha o app. |
| Ferramentas | Resetar | Volta tudo ao padrão, incluindo especiais e N personalizado. |
| Sobre | Documentação | Abre a página do projeto. |

---

## Lógica de funcionamento

```
senha + salt ──► normalização Unicode (NFC)
             ──► scrypt(senha, salt, N, r, p, dklen = 32)   → chave de 256 bits
             ──► SHAKE-256(chave)                            → fluxo determinístico de bytes
             ──► mapeamento para o alfabeto                  → saída final
```

1. **Normalização:** senha e salt passam por NFC, para que um mesmo acento tenha sempre os mesmos bytes, independentemente de como foi digitado.
2. **Derivação da chave:** o `scrypt` é lento e exige muita memória de propósito, o que torna ataques de força bruta caros.
3. **Fluxo de bytes:** a chave alimenta o `SHAKE-256`, que produz quantos bytes forem necessários.
4. **Montagem da saída:**
   - O alfabeto é formado por maiúsculas, minúsculas, números e especiais.
   - Os caracteres são sorteados a partir do fluxo, descartando valores que causariam viés estatístico.
   - A saída **sempre** contém ao menos uma maiúscula, uma minúscula, um número e um especial.
   - Um embaralhamento determinístico (Fisher-Yates) evita que esses caracteres garantidos fiquem sempre nas primeiras posições.

Não há nada aleatório no processo: nenhum `random`, data/hora ou salt gerado automaticamente.

### Requisições de rede

O mhash **não faz nenhuma requisição de rede**. Senha, salt e resultado nunca saem do seu computador. A única ação que acessa a internet é o menu *Sobre → Documentação*, que abre o navegador.

---

## Requisitos e bibliotecas

A aplicação usa apenas a biblioteca padrão do Python:

| Biblioteca | Uso |
|------------|-----|
| `hashlib` | `scrypt` e `SHAKE-256` |
| `unicodedata` | Normalização NFC |
| `tkinter` | Interface gráfica |
| `threading` / `queue` | Geração em segundo plano, sem travar a janela |
| `json` / `pathlib` / `os` | Importar, exportar e salvar a sessão |
| `webbrowser`, `math`, `time`, `string`, `sys` | Apoio |

**Opcional:** `cryptography`, apenas para N acima de 2^20.

**Ambiente de referência:** Python **3.13.5** e Unicode **15.1.0**. Se o ambiente for diferente, o app avisa e não inicia, porque isso poderia alterar o resultado (veja [Determinismo](#determinismo-e-suas-configurações)). A versão `.exe` já inclui tudo o que precisa.

Arquivos opcionais ao lado do script: `mhash.png` (ícone), `eye-show.png` e `eye-hide.png` (botões de mostrar/ocultar). Sem eles, o app usa texto no lugar.

---

## Como executar

### Versão portátil (`.exe`)

Baixe o executável na [tabela acima](#download) e abra. Não precisa instalar nada.

### A partir do código-fonte

```bash
python mhash.py
```

Para usar N acima de 2^20 (opcional):

```bash
pip install cryptography
```

### Gerando o `.exe`

O arquivo `.bat` do projeto gera o executável portátil (empacotamento com PyInstaller em arquivo único). Basta executá-lo e pegar o `.exe` gerado.

---

## Determinismo e suas configurações

O resultado só se repete se **tudo** o que o produz for idêntico. Isto inclui:

- a senha e o salt (um espaço a mais já gera outro resultado);
- o tamanho da saída;
- o nível de complexidade ou o N personalizado;
- os caracteres especiais adicionais.

Além disso, **qualquer alteração no modelo padrão da aplicação quebra o determinismo**. Isso vale para o conjunto de especiais padrão, os parâmetros dos níveis (`N`, `r`, `p`), o algoritmo de montagem da saída ou a versão do Python e do Unicode. Se isso acontecer, as saídas geradas antes deixam de bater e **não podem ser recuperadas**.

Por isso:

> **Exporte suas configurações pessoais** (*Arquivo → Configurações → Exportar*) e guarde o arquivo em um lugar seguro. Sem elas, você não consegue reproduzir o mesmo resultado.

Se você usa uma versão modificada do código, mantenha também uma cópia dela.

### Arquivos gerados

**Configurações exportadas** (`.txt` com conteúdo JSON):

```json
{
  "app": "mhash",
  "versao": 1,
  "salt": "meu-salt",
  "tamanho": 32,
  "complexidade": 2,
  "n_personalizado": null,
  "caracteres_especiais": ""
}
```

**Sessão** (somente se "Manter dados da sessão" estiver marcado): `mhash_sessao.txt`, em `%APPDATA%\mhash\` no Windows ou em `~/.config/mhash/` nos demais sistemas.

A senha e o resultado **nunca** são gravados. O salt, porém, fica em texto simples nesses arquivos. Trate-os com cuidado.

---

## Cuidados

- **Não há limite para o tamanho da saída.** Os testes não cobriram valores estratosféricos, então vá com calma para não explodir o seu computador (brincadeira, mas só um pouco). Quanto maior o tamanho, mais tempo o cálculo leva.
- **N personalizado consome muita memória.** Confira o valor exibido na tela (1 a 4 GiB) antes de gerar.
- **Quem tiver sua senha e suas configurações consegue gerar o mesmo resultado.** Use uma senha simples que ainda assim só você conheça, e um salt diferente para cada serviço.

---

## Planos futuros

- Distribuição por linha de comando
- Pacote `.deb`

## Contribuições

Contribuições são bem-vindas! Abra uma *issue* para sugestões e problemas, ou envie um *pull request*.

Ao propor mudanças, lembre-se: alterações no algoritmo, nos parâmetros ou no conjunto de especiais padrão quebram o determinismo para quem já usa o app. Esse tipo de mudança precisa ser discutida antes.
