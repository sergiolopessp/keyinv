# `keyinv` — CLI Portátil de Inventário Pós-Quântico em Go (1.25+)

Ferramenta de linha de comando escrita em **Go (100% biblioteca padrão)** para executar o **Passo 1** da migração pós-quântica recomendada pela NSA e pelo NIST: **inventariar onde a criptografia vulnerável é usada**.

## Arquitetura Modular (Execução Independente ou Combinada)

A CLI é organizada em **3 módulos independentes**. Nenhum módulo roda implicitamente — você escolhe exatamente o que quer auditar (um único módulo isolado ou qualquer combinação deles no mesmo CSV):

| Flag | Módulo | O que faz | Acessa rede? | Acessa disco? |
| :--- | :--- | :--- | :---: | :---: |
| `-dir <caminho>` | **Repositório / Código** | Varre arquivos em paralelo (`filepath.WalkDir` + worker pool + engine RE2 $O(n)$) buscando RSA, ECDSA (P-256/P-384), `secp256k1`, Ed25519, ECDH/X25519, Diffie-Hellman e cabeçalhos PEM de chaves privadas (**sem nunca imprimir segredos**). | Não | Sim (`<caminho>`) |
| `-ssh` | **Chaves SSH Locais** | Lista os tipos de chaves públicas em `~/.ssh/*.pub` (classificando entre RSA e ECC). | Não | Sim (`~/.ssh`) |
| `-host <lista>` | **Auditoria TLS 1.3 & CA** | Conecta em um ou mais hostnames (`host1,host2:8443`) usando `crypto/tls` do Go 1.25+, verifica se **`X25519MLKEM768`** foi negociado (`ConnectionState.CurveID`) **e alerta se alguma CA da cadeia usa `ECDSA P-256`** (prazo do Chrome em 15/03/2027). | Sim | Não |

> Se nenhum módulo for informado (`./keyinv` sem flags), a CLI exibe a ajuda com exemplos e encerra com código de saída `2`.

Todas as execuções geram CSV padronizado no `stdout`, deixando intencionalmente vazias as colunas `owner`, `created` e `can_we_rotate` para governança do time.

---

## Compilação e Testes Locais (Go 1.25+)

```bash
# Rodar testes unitários
go test -v ./...

# Compilar binário estático único
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o keyinv .
```

## Exemplos de Uso por Módulo

### 1. Somente Módulo de Repositório (`-dir`) — sem rede, sem `~/.ssh`

```bash
./keyinv -dir ./testdata/sample-repo
```

### 2. Somente Módulo de Chaves SSH Locais (`-ssh`) — sem varrer repos, sem rede

```bash
./keyinv -ssh
```

### 3. Somente Módulo de Auditoria TLS 1.3 + CA P-256 (`-host`) — sem varrer disco

```bash
# Um domínio
./keyinv -host cloudflare.com

# Múltiplos domínios/portas separados por vírgula
./keyinv -host cloudflare.com,dev.to,api.seu-dominio.com.br:8443
```

### 4. Combinando Módulos no Mesmo Inventário CSV

```bash
# Repositório + TLS público (comum em pipelines CI/CD)
./keyinv -dir ./meu-servico -host api.seu-dominio.com.br > crypto-inventory.csv

# Auditoria completa da máquina do dev (repositório + SSH + TLS)
./keyinv -dir ./meu-servico -ssh -host api.seu-dominio.com.br > crypto-inventory.csv
```

---

## Execução via Container Docker `FROM scratch` (~7 MB)

```bash
# Build da imagem mínima multi-stage
docker build -t keyinv:latest .

# 1. Somente módulo de repositório (montado read-only, sem rede necessária)
docker run --rm --network none \
  -v "$(pwd)/testdata/sample-repo:/repo:ro" \
  keyinv:latest -dir /repo

# 2. Somente módulo TLS (não precisa montar nenhum volume!)
docker run --rm keyinv:latest -host cloudflare.com,dev.to

# 3. Combinando repositório + auditoria TLS no mesmo CSV
docker run --rm \
  -v "$(pwd)/testdata/sample-repo:/repo:ro" \
  keyinv:latest -dir /repo -host cloudflare.com > crypto-inventory.csv
```
