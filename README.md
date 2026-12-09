# pqcscan: maturidade criptográfica pós-quântica em CI/CD

Ferramenta de análise estática no estilo SonarQube. Ela **inventaria** os algoritmos criptográficos de um repositório, **classifica** cada um segundo o NIST IR 8547 (out/2026), **sugere** a migração e calcula um **Índice de Maturidade PQC (0–10)** que pode servir de *quality gate* no pipeline.

Não tem dependências: só a biblioteca padrão do Python ≥ 3.11.

---

## 1. Avaliação da ideia

### O que sustenta a ideia
- **O NIST pede isso explicitamente.** O IR 8547 §1 diz que as organizações devem começar *"with cryptographic inventories, migration planning, and early deployments"*. Um scanner em CI produz o inventário de forma contínua, e não como uma planilha feita uma única vez.
- **Os prazos já são concretos e cobráveis.** Algoritmos quantum-vulneráveis passam a ser *depreciados após 2030* e *desautorizados após 2035*. Para sistemas HVA, a EO 14412 / OMB M-26-15 exige KEM PQC até 31/12/2030, assinatura PQC até 31/12/2031 e TLS 1.3 até 02/01/2030. Primitivas de 112 bits também deixam de valer em 2030. Isso permite que a severidade de um achado **dependa da data**, e o mesmo código piora com o tempo se ninguém agir.
- **HNDL dá urgência ao estabelecimento de chaves.** O teorema de Mosca (§3) pode ser parametrizado por projeto (X = vida útil do dado, Y = tempo de migração, Z = ano estimado de um CRQC).
- **O SDK do HSM é um diferencial real.** Os scanners existentes conhecem OpenSSL, JCA e afins, mas não as APIs proprietárias de HSM. O `dinamo.h` já oferece ML-KEM, ML-DSA e SLH-DSA (`ALG_ML_*`, `ALG_SLH_DSA_*`, `DKemEncaps/Decaps`), e também DES, RC4, RSA-512, secp112r1 e alt_bn128. Ou seja, o código do cliente pode estar em qualquer ponto do espectro.

### Riscos e limitações (e como a ferramenta lida com eles)
| Risco | Mitigação aplicada |
|---|---|
| **Já existem ferramentas parecidas**: plugin *sonar-cryptography* da IBM / CBOMkit (PQCA), regras de crypto do Semgrep e do CodeQL. | Não competir em detecção genérica. Os diferenciais são: (a) índice de maturidade com política temporal NIST, (b) suporte a SDKs de HSM (Dinamo), (c) exportar para os ecossistemas existentes: **SARIF**, **SonarQube Generic Issues** e **CycloneDX 1.6 CBOM**. |
| A análise estática **não vê o que acontece em tempo de execução**: grupo TLS negociado, algoritmo vindo de banco de dados, chaves dentro do HSM. | Também se varrem configurações (nginx, sshd, YAML) e certificados PEM (OIDs). Para o restante, é preciso complementar com varredura de rede (TLS/SSH) e com o inventário do próprio HSM (`DListObjs`). Ver o roadmap. |
| **Falsos positivos**: MD5 usado como checksum, listas de "algoritmos suportados", nomes em mensagens. | Comentários e docstrings são ignorados; literais são comparados de forma **ancorada**; `usedforsecurity=False` e contextos como etag/checksum rebaixam a severidade (*hotspot*); supressão com justificativa via `pqcscan:ignore[REGRA]`; CA bundles são ignorados. Na stdlib do Python (644 arquivos, ~2 s) os achados restantes são, em sua maioria, usos reais (CRAM-MD5, HTTP Digest) ou listas de algoritmos *suportados* (`hashlib.py`). Distinguir "suporta" de "usa" exige análise de fluxo (ver o roadmap). |
| **IDs numéricos ambíguos no Dinamo**: `ALG_SHA1 == 2 == ALG_3DES_112`. | O valor é resolvido pelo **contexto da chamada** (`DGenerateKey`: namespace de chaves; `DCreateHash`: namespace de hash) e gera a regra PQC013. |
| **O índice pode ser "gamificado"** ou ser lido como uma certificação. | Cada nota é decomposta em 4 dimensões, com tetos explícitos e penalidades visíveis. É um indicador de **tendência e priorização**, não uma conformidade FIPS. |
| O uso de RSA/ECC (assinatura ou KEM?) **nem sempre é determinável**. | Quando o uso é indefinido, assume-se o pior caso (KEM, por causa do HNDL) e a dimensão D2 usa peso intermediário (1,5). |
| A base de conhecimento envelhece (HQC e FN-DSA ainda serão publicados, p. ex.). | A base fica isolada em `kb.py`. `pqcscan dinamo-coverage dinamo.h --strict` reprova o CI quando o fabricante acrescenta um `ALG_*` que ainda não foi classificado (hoje: 251/251 classificados). |

**Veredito:** a ideia é viável e útil, desde que seja posicionada como **inventário contínuo + priorização temporal + gate de regressão** (não deixar entrar RSA-1024 ou ECB novos), e não como prova de segurança. O maior valor está em **aplicar o gate só ao código novo** (baseline), como faz o SonarQube, e em **produzir o CBOM** que as normas pedem.

---

## 2. Arquitetura

```
           ┌────────────────────────── detectores ─────────────────────────┐
arquivos → │ literais ancorados │ APIs por linguagem │ Dinamo SDK │ config │ PEM/OIDs │
           └───────────────┬───────────────────────────────────────────────┘
                           ▼  (algoritmo, uso kem/sig, local)
                  kb.py: catálogo NIST IR 8547 (bits, categoria PQ, status)
                           ▼
                  policy.py: perfil + data + Mosca → regra/severidade
                           ▼
                  scoring.py: D1..D4 → índice 0-10, nota A-E, nível 0-5
                           ▼
   text │ json │ SARIF │ SonarQube │ CycloneDX CBOM │ Markdown (PR) │ HTML
```

Linguagens: C/C++, Java/Kotlin, C#, Python, Go, JS/TS, além de configurações (nginx/apache/sshd/openssl.cnf/YAML/properties) e PEM.

### Regras
| Regra | Descrição |
|---|---|
| PQC001 | KEM/troca de chaves quantum-vulnerável (RSA, ECDH, DH, X25519): risco HNDL |
| PQC002 | Assinatura quantum-vulnerável (ECDSA, EdDSA, RSA) |
| PQC003 | Algoritmo quebrado/desautorizado (MD5, SHA-1, DES, 3DES, RC4…) |
| PQC004 | Chave/curva insuficiente (RSA < 2048, curvas < 224, alt_bn128) |
| PQC005 / 006 | Modo inseguro (ECB) / padding inseguro (RSA raw, PKCS#1 v1.5 enc, X9.31) |
| PQC007 | Primitiva de 112 bits (SHA-224, HMAC-SHA1…), desautorizada em 2030 |
| PQC008 | Protocolo obsoleto (SSL, TLS 1.0/1.1, suites fracas, kex SSH SHA-1) |
| PQC009 / 014 | Chave privada no repositório / validação TLS ou JWT desativada |
| PQC010 / 011 | Parâmetro PQC fora do recomendado (ML-KEM-512) / HBS com estado (LMS/XMSS) |
| PQC012 | Pré-padrão (Kyber, Dilithium, X25519Kyber768Draft00) ou fora da lista NIST |
| PQC013 | ID numérico de algoritmo (Dinamo) |
| PQC015 | Domínio EFT/pagamentos com dependência de TDES |
| PQC100–102 | Positivos: PQC, híbrido, simétrico aprovado (alimentam o inventário e o índice) |

Severidade temporal (perfil `general`):

| Situação | até 2030 | 2031–2035 | após 2035 |
|---|---|---|---|
| KEM vulnerável com risco HNDL (Mosca) | CRITICAL | CRITICAL | BLOCKER |
| KEM vulnerável sem risco HNDL | MAJOR | CRITICAL | BLOCKER |
| Assinatura vulnerável | MINOR (MAJOR a menos de 2 anos) | MAJOR | BLOCKER |
| Primitiva de 112 bits | MINOR/MAJOR | CRITICAL | CRITICAL |

O perfil `federal-hva` antecipa os BLOCKERs para depois de 31/12/2030 (KEM) e de 31/12/2031 (assinatura).

---

## 3. Índice de Maturidade PQC (0–10)

| Dimensão | Peso | Cálculo |
|---|---|---|
| **D1 Higiene clássica** | 30% | `10·exp(−P/8)`, com P = soma das penalidades de regras clássicas, deduplicadas por (regra, algoritmo, arquivo): BLOCKER 4, CRITICAL 2, MAJOR 1, MINOR 0,3 |
| **D2 Prontidão quântica** | 35% | fração ponderada dos usos assimétricos que já são PQC ou híbridos. Peso de KEM = 2 (HNDL), de assinatura = 1, de uso indefinido = 1,5. Pré-padrão conta 0,5 |
| **D3 Robustez simétrica** | 15% | média por categoria PQ (cat5 = 10, cat4 = 9, cat3 = 8, cat2 = 7, cat1 = 6, 112 bits = 3, quebrado = 0) |
| **D4 Agilidade** | 20% | `10 − 2·log2(arquivos com cripto)`, mais +1,5 se os algoritmos estão em configuração, +1,5 se clássico e PQC coexistem, e −0,5 por ID numérico (máximo −3) |

- Dimensões sem evidência saem da média (os pesos são renormalizados).
- **Tetos:** um BLOCKER clássico limita o índice a 4,0; um CRITICAL clássico, a 6,0. Um algoritmo quantum-vulnerável **com prazo vencido** também limita a 4,0. Antes do prazo, a exposição quântica é medida só em D2, sem penalização dupla.
- **Níveis:** 0 Crítico (< 2) · 1 Legado (2–4) · 2 Higiene clássica (4–6) · 3 Em transição (6–7,5) · 4 Quantum-ready (7,5–9) · 5 Quantum-safe/Ágil (≥ 9). **Notas:** A ≥ 8,5 · B ≥ 7 · C ≥ 5 · D ≥ 3 · E.

Exemplos incluídos (referência: 09/12/2026):

| Projeto | Índice | Observação |
|---|---|---|
| `examples/legacy-app` (Dinamo RSA-1024/3DES/ECB, MD5, TLS 1.0, cert RSA-2048 com SHA-1) | **1,5 / E** | teto por BLOCKER, D1 = 0, D2 = 0 |
| `examples/pqc-app` (Dinamo ML-KEM-768/ML-DSA-65/SLH-DSA, Go X25519MLKEM768, cert ML-DSA, sshd mlkem768x25519) | **9,4 / A** | ainda há P-384 legado (CRITICAL por HNDL) |
| `examples/pqc-app` com `--profile federal-hva --as-of 2031-06-01` | **4,0 / D** | o P-384 legado passa do prazo e vira BLOCKER |

---

## 4. Uso

```bash
pip install .                                # ou: python -m pqcscan ...
pqcscan scan . -o html=report.html -o cbom=cbom.json -o sarif=out.sarif
pqcscan scan . --fail-under 6 --fail-on critical          # quality gate
pqcscan scan . --write-baseline .pqcscan-baseline.json    # congela o legado
pqcscan scan . --baseline .pqcscan-baseline.json --new-only --fail-on major  # gate só p/ código novo
pqcscan scan . --profile federal-hva --as-of 2031-01-01   # simula o futuro
pqcscan scan . --data-lifetime 25                         # dados médicos/governo (Mosca X)
pqcscan dinamo-coverage /caminho/dinamo.h --strict        # base cobre o SDK atual?
pqcscan rules
```

- Para suprimir um achado com justificativa, use um comentário na mesma linha: `// pqcscan:ignore[PQC001] cliente legado, remoção em 2029`.
- Para configurar por repositório, use `.pqcscan.toml` (ver `.pqcscan.toml.example`).
- Templates de CI estão em `ci/`: GitHub Actions (SARIF no Code Scanning, resumo no job), GitLab (relatório SAST) e SonarQube (`sonar.externalIssuesReportPaths`).

Testes: `python -m unittest discover -s tests`. Os testes validam as tabelas numéricas do Dinamo contra o `dinamo.h` real; defina `DINAMO_H` para apontar para o arquivo.

---

## 5. Roadmap sugerido
1. **Análise de fluxo de dados** (tree-sitter/CodeQL) para resolver `nAlgId` vindo de variáveis e distinguir uso de KEM e de assinatura.
2. **Inventário em tempo de execução**: sonda TLS/SSH (grupos e assinaturas negociados) e leitura dos objetos do HSM (`DListObjs` / `DGetObjInfo`), mesclados ao mesmo CBOM.
3. **Dependências (SCA)**: versões de OpenSSL (≥ 3.5 tem ML-KEM/ML-DSA), BouncyCastle, Go (≥ 1.24 `crypto/mlkem`), JDK (≥ 24) e firmware do HSM, avaliando a *capacidade* de migrar.
4. **Painel histórico**: guardar o índice por commit e mostrar a tendência, como o "new code period" do SonarQube.
5. **Calibração dos pesos** com projetos reais (os pesos atuais são uma proposta inicial, configuráveis em `scoring.py`).
