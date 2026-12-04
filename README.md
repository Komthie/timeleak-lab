<p align="center">
  <img src="docs/images/banner.png" alt="TimeLeak Lab" width="720">
</p>

# ⏱️ TimeLeak Lab

Laboratório didático para **detectar e entender vazamentos de tempo (timing side-channels)**: quando o *tempo* que uma função leva a executar entrega informações sobre um segredo.

Só biblioteca padrão do Python, zero dependências obrigatórias.

> **Ideia central:** o tempo de execução também é uma saída do programa. Se ele depende do segredo, quem sabe medir consegue descobrir o segredo sem nunca ver a resposta.

## O que o projeto faz

1. **Detecta** vazamento de tempo com um teste estatístico (t de Welch), na linha do [dudect](https://eprint.iacr.org/2016/1123) (Reparaz, Balasch e Verbauwhede, 2017).
2. **Ataca** (em alvos de brinquedo, locais e seus) para mostrar como um segredo é recuperado byte a byte só medindo tempo.
3. **Compara** implementações vulneráveis e seguras de comparação de segredos (`early exit`, `==`, acumulador XOR, `hmac.compare_digest`).
4. Funciona como **ferramenta**: você pode testar a *sua* função de comparação e usar o código de saída em CI.

## Como funciona

### Por que existe o vazamento

```python
def check(secret, guess):
    for a, b in zip(secret, guess):
        if a != b:
            return False      # sai no primeiro byte errado
    return True
```

Quanto mais bytes do palpite estão corretos, mais a função demora. Testando todos os candidatos de uma posição, o que demora mais é o certo; repete-se para a próxima posição. Em vez de `36^8` tentativas, bastam `36 × 8`.

### Como a detecção funciona

1. Define-se duas classes de entrada: **fixa** (o próprio segredo) e **aleatória** (bytes aleatórios do mesmo tamanho).
2. Mede-se o tempo de milhares de chamadas, com as classes **embaralhadas** (para deriva de CPU não virar falsa diferença).
3. Descartam-se as maiores medições em vários níveis de corte (outliers causados pelo SO) e calcula-se o **t de Welch** em cada um.
4. Veredito pelo maior |t|:

| \|t\| máximo | Veredito |
|---|---|
| < 4,5 | sem evidência de vazamento |
| ≥ 4,5 | provável vazamento |
| ≥ 10 | vazamento |

### Detalhes que o projeto trata (e que são boas lições)

- **Cópias distintas na classe fixa:** o `==` do CPython tem um atalho de identidade; passar o mesmo objeto criaria um "vazamento" falso, que é só artefato da medição.
- **GC desligado durante a medição:** pausas do coletor de lixo são ruído puro.
- **Entradas preparadas antes de medir**, para que a geração delas não entre no tempo.
- **Amplificação opcional (`--amplify-ns`):** em Python, o vazamento por byte é muito pequeno. O alvo `loop` espera alguns nanossegundos por byte correto para o laboratório ser reproduzível em qualquer máquina. Em código real o princípio é o mesmo, só exige mais amostras.

## Instalação

Requer Python 3.9+.

```bash
git clone https://github.com/<seu-usuario>/timeleak-lab.git
cd timeleak-lab

# opcional: só para gerar histogramas
pip install matplotlib
```

Não precisa instalar nada para rodar: use `python -m timeleak` na raiz do repositório. (Se preferir o comando `timeleak`: `pip install -e .`)

## Uso

```bash
# 1) Demonstração completa (detecção em todos os alvos + ataque contra 'loop' e 'hmac')
python -m timeleak demo

# 2) Listar alvos
python -m timeleak list

# 3) Detectar vazamento em um alvo
python -m timeleak detect loop
python -m timeleak detect hmac --samples 50000

# 4) Salvar histograma dos tempos (requer matplotlib)
python -m timeleak detect loop --plot loop.png

# 5) Saída em JSON; código de saída 1 se houver vazamento (útil em CI)
python -m timeleak detect xor --json

# 6) Recuperar um segredo medindo tempo (alvo de brinquedo local)
python -m timeleak attack loop
python -m timeleak attack hmac        # deve falhar: tempo constante
```

Alvos disponíveis:

| Alvo | O que é | Esperado |
|---|---|---|
| `loop` | loop Python com saída antecipada (+ amplificação) | vulnerável |
| `bytes_eq` | `secret == guess` | diferença minúscula (inconclusivo) |
| `xor` | acumulador XOR sobre todos os bytes | seguro |
| `hmac` | `hmac.compare_digest` | seguro |

### Na prática

Saída real de `python -m timeleak demo` (os números variam conforme a máquina):

![Demo no terminal](docs/images/demo-terminal.png)

**Um alvo vulnerável contra um seguro** (`python -m timeleak detect loop --plot ...`). Quando as duas distribuições de tempo se separam, o tempo depende do segredo:

| `loop` (vulnerável) | `hmac.compare_digest` (seguro) |
|---|---|
| ![histograma loop](docs/images/hist-loop.png) | ![histograma hmac](docs/images/hist-hmac.png) |

**O ataque, posição por posição.** Para o 1º byte, o candidato correto (laranja) leva alguns microssegundos a mais que os outros:

![Ataque posição 1](docs/images/attack-position1.png)

#### Sobre o `bytes_eq` (`==`)

Este é o caso mais instrutivo. As medianas são idênticas até a segunda casa decimal, e o veredito **muda de execução para execução**: com 10 mil amostras às vezes aparece como "sem evidência", às vezes como vazamento; com 200 mil costuma ser marcado. Além disso, o **sinal** do |t| não é consistente (a classe fixa ora parece mais rápida, ora mais lenta), o que sugere que parte do efeito vem da própria medição (layout de memória, predição de desvios, resolução do timer) e não só do `memcmp`. Em Python, abaixo de certa escala, não dá para separar vazamento real de artefato de medição, e essa é a lição.

## Teste a sua própria função

```python
from timeleak.detector import detect_leak

def minha_comparacao(segredo: bytes, palpite: bytes) -> bool:
    ...  # sua implementação

relatorio = detect_leak(minha_comparacao, segredo=b"token-de-teste-123", samples=50000)
print(relatorio.verdict, relatorio.t_max)
```

Para regenerar as imagens: `pip install matplotlib && python docs/make_figures.py`.

## Estrutura

```text
timeleak-lab/
├── timeleak/
│   ├── stats.py      # t de Welch e percentis (sem dependências)
│   ├── targets.py    # alvos: loop, bytes_eq, xor, hmac
│   ├── detector.py   # detecção estilo dudect
│   ├── attack.py     # recuperação byte a byte por tempo (oráculo local)
│   ├── plot.py       # histograma opcional
│   └── cli.py        # linha de comando
├── docs/
│   ├── make_figures.py   # regenera as imagens a partir de execuções reais
│   └── images/
├── tests/
├── pyproject.toml
└── README.md
```

Testes:

```bash
python -m unittest discover -s tests -t . -v
```

`test_stats.py` é determinístico. `test_detector.py` mede tempo real e pode oscilar em máquinas muito carregadas.

## Limitações (leia antes de tirar conclusões)

- **"Sem evidência" não significa "seguro".** O teste só prova presença de vazamento, nunca ausência. Poucas amostras ou muito ruído podem esconder um vazamento real.
- **Artefatos de medição.** Diferenças de décimos de nanossegundo (como no `==`) podem vir de cache, layout de memória ou do timer, não do algoritmo.
- **Medição em processo, em Python.** Ataques reais passam por rede, jitter e outros processos; costumam exigir muito mais amostras e filtragem estatística.
- **O `loop` usa amplificação artificial** para ser didático. Sem ela (`--amplify-ns 0`), o vazamento por byte é bem menor.
- **Só testa comparação de segredos** com dois grupos de entrada (fixa vs. aleatória). Vazamentos que dependem de outras propriedades dos dados exigem outras classes de teste.
- O ataque assume que o **tamanho do segredo é conhecido**. Na prática, o tamanho também pode vazar por tempo.
- O maior |t| entre vários cortes aumenta levemente a chance de falso positivo, como no dudect.

## Como se defender

- Compare segredos com `hmac.compare_digest` (Python), `subtle.ConstantTimeCompare` (Go), `CRYPTO_memcmp` (OpenSSL) ou equivalentes.
- Compare **hashes/HMACs** de ambos os lados em vez do segredo bruto.
- Aplique **limite de tentativas** e *rate limiting*: dificulta qualquer ataque estatístico.
- Teste suas implementações com ferramentas como [dudect](https://github.com/oreparaz/dudect) em C/C++ ou este laboratório em Python.

## Ideias para evoluir

- Alvo HTTP local (servidor `http.server` vulnerável) medindo o tempo da requisição.
- Mais alvos: verificação de HMAC, comparação de senha/hash, validação de token.
- Classes de teste adicionais (ex.: bytes iguais só no prefixo).
- Modo de detecção contínua (incremental) que para assim que |t| passar do limiar.
- *Harness* em C/Rust para comparar com o resultado em Python.

## Aviso ético

Projeto **educacional**. Os ataques rodam apenas contra funções de brinquedo dentro do próprio processo. Não use essas técnicas contra sistemas sem autorização explícita.

## Referências

- P. Kocher. *Timing Attacks on Implementations of Diffie-Hellman, RSA, DSS, and Other Systems.* CRYPTO 1996.
- O. Reparaz, J. Balasch, I. Verbauwhede. *Dude, is my code constant time?* DATE 2017.
- Documentação do Python: [`hmac.compare_digest`](https://docs.python.org/3/library/hmac.html#hmac.compare_digest).

## Licença

MIT. Veja Komthie .
