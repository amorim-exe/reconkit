# reconkit

Ferramenta de recon em linha de comando para **bug bounty**, feita para Linux. Ela enumera subdomínios, escaneia portas, testa a web e procura endpoints de API expostos, sempre respeitando um **arquivo de escopo**.

![reconkit rodando](docs/terminal.svg)

## Recursos

- **Subdomínios:** consulta o crt.sh (logs públicos de certificados) e faz brute force DNS com wordlist própria. Detecta DNS wildcard e pula o brute force nesse caso.
- **Portas:** scan TCP com conexão completa, com top portas ou intervalo que você escolher.
- **Web:** GET na raiz de cada porta aberta, mostrando status, server e título da página.
- **API:** GET em caminhos comuns (`/api`, `/swagger.json`, `/graphql`, `/actuator`, etc.) e classificação do resultado.
- **Escopo obrigatório:** todo alvo é checado antes de qualquer requisição. Fora do escopo, é descartado.
- **Saída organizada:** JSON, Markdown e lista de subdomínios em uma pasta.
- **Sem dependências:** só biblioteca padrão do Python.

## Requisitos

- Linux (testado em distribuições com Python 3.8 ou superior)
- Python 3.8+
- Nenhum `pip install` necessário

## Instalação

```bash
git clone https://github.com/amorim-exe/reconkit.git
cd reconkit
python3 reconkit.py --help
```

Opcional: torne o script executável.

```bash
chmod +x reconkit.py
./reconkit.py --help
```

## Uso rápido

Você precisa de **três coisas**: o arquivo `.py`, um arquivo de escopo e um alvo (domínio, IP ou lista de alvos). A saída vai para a pasta que você escolher com `-o`.

```bash
# 1. Crie o arquivo de escopo com o que o programa listou
cp scope.example.txt scope.txt
nano scope.txt

# 2. Rode o recon num domínio (enumera subdomínios e testa todos)
python3 reconkit.py -s scope.txt -t exemplo.com -o out/exemplo

# 3. Rode num IP específico, só portas de 1 a 1024
python3 reconkit.py -s scope.txt -t 203.0.113.10 --ports 1-1024 -o out/ip

# 4. Rode numa lista de alvos, sem scan de portas, identificando seu programa
python3 reconkit.py -s scope.txt -i alvos.txt --no-ports \
    -H "X-Bug-Bounty: seunome" -o out/lote
```

## Arquivo de escopo

O escopo é o que impede o reconkit de testar algo que o programa não autorizou. Copie o texto do programa com cuidado.

```text
*.exemplo.com         # subdomínios de exemplo.com (apex não incluído)
exemplo.com           # somente este host exato
203.0.113.0/28        # IPs ou CIDR listados explicitamente
!blog.exemplo.com     # exclusão: o programa marcou como fora do escopo
!*.legado.exemplo.com # exclusão de um wildcard inteiro
```

Regras que valem a pena saber:

- `-t exemplo.com` só enumera subdomínios se o escopo tiver `*.exemplo.com`. Se o alvo não estiver no escopo, ele é ignorado com um aviso.
- Exclusões (`!`) têm prioridade sobre inclusões.
- Portas só são escaneadas em **IPs que estão no escopo**. Um subdomínio pode resolver para um CDN ou um provedor de nuvem de terceiros, e escanear esse IP pode estar fora da lei. Use `--scan-resolved` apenas se o alvo for dono do IP.

## Argumentos

| Argumento | Descrição |
|---|---|
| `-s, --scope ARQ` | **Obrigatório.** Arquivo de escopo. |
| `-t, --target ALVO` | Domínio, IP ou `*.dominio` para enumerar. Pode repetir. |
| `-i, --input ARQ` | Arquivo com alvos, um por linha. Linhas com `#` são ignoradas. |
| `-o, --out PASTA` | Pasta de saída (padrão: `recon_out`). |
| `--no-subs` | Não enumera subdomínios. |
| `--no-brute` | Usa só o crt.sh, sem brute force DNS. |
| `--wordlist ARQ` | Wordlist de subdomínios, uma por linha. |
| `--no-ports` | Não escaneia portas. |
| `--ports SPEC` | `top` (padrão), `1-1024` ou `22,80,443`. |
| `--port-conc N` | Conexões TCP simultâneas (padrão: 100). |
| `--port-timeout S` | Timeout de cada conexão TCP em segundos (padrão: 1.5). |
| `--scan-resolved` | Escaneia IPs resolvidos mesmo fora do escopo de IP. Use com cuidado. |
| `--no-api` | Não procura endpoints de API. |
| `--rps N` | Requisições DNS/HTTP por segundo (padrão: 5). Baixe se o programa pedir. |
| `--threads N` | Threads para hosts e DNS (padrão: 20). |
| `--timeout S` | Timeout HTTP em segundos (padrão: 8). |
| `--ua TEXTO` | User-Agent. Identifique-se se o programa pedir. |
| `-H, --header "Nome: valor"` | Header extra. Pode repetir. |
| `--no-banner` | Não mostra o banner. |

## Saída

Cada execução gera a pasta indicada em `-o`:

| Arquivo | Conteúdo |
|---|---|
| `results.json` | Tudo que foi coletado, por host, em formato estruturado. |
| `summary.md` | Resumo legível: IPs, portas abertas, web e achados de API. |
| `subdomains.txt` | Lista de subdomínios encontrados e dentro do escopo. |

Classificações de API:

| Veredito | Significado |
|---|---|
| `aberta-sem-auth` | Retornou 200 com JSON sem autenticação. Vale investigar. |
| `documentacao-exposta` | Swagger, OpenAPI ou Redoc acessível. |
| `graphql-provavel` | Respondeu como GraphQL sem query. Teste manualmente dentro do escopo. |
| `exige-auth` | 401 ou 403. A API existe, mas pede autenticação. |

Esses são **sinais para investigar**, não achados confirmados. Valide cada um manualmente antes de reportar.

## Exemplo de execução

Saída ilustrativa, com domínios fictícios:

```text
[+] crt.sh exemplo.com: 47 nomes
[+] exemplo.com: 9 subdomínios no escopo
[!] FORA DO ESCOPO, ignorado: evil.com
[+] analisando 10 hosts com 20 threads
[+] concluído: 10 hosts, 9 subdomínios, 2 hosts com endpoints de API
[+] resultados em: out/exemplo
```

## Boas práticas

- Leia a política do programa e a seção de safe harbor antes de rodar.
- Comece com `--rps` baixo e `--ports top`. Aumente depois, se o programa permitir.
- Use duas contas de teste suas, nunca dados reais de terceiros.
- Não use o reconkit para DoS, força bruta de login ou exploração. Ele não faz nada disso, e não deve ser alterado para isso dentro de um programa.

## Aviso legal

Use **somente** em ativos que você tem autorização explícita para testar, como programas de bug bounty, pentests contratados ou ambientes de laboratório que você controla. O autor não se responsabiliza por uso fora do escopo autorizado.

## Licença

Distribuído sob a licença MIT. Veja o arquivo [LICENSE](LICENSE).

## Limitações

- Sem suporte a IPv6 no scan de portas.
- O certificado TLS é verificado. Sites com certificado inválido não respondem e não aparecem como alvo web.
- Os caminhos de API e a wordlist padrão são curtos. Para mais cobertura, use `--wordlist` com uma lista maior.
- Um WAF que responde 403 em todos os caminhos aparece como `exige-auth`. Confira antes de dar peso a isso.

## Roteiro

- Comparação entre execuções para detectar subdomínios e portas novos.
- Extração de endpoints a partir de arquivos JavaScript.
