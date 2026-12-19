# GT-FRAMEWORK-007-REAUDIT-002

## Retomada
- Feito e provado: auditoria independente de `6e26854` (FIX-001) em modo estrito, lote, HTTP e API; 3 defeitos corrigidos em `e3060cf`; CI 11/11 verde nesse SHA; instalação como consumidor externo ok.
- Decisões fechadas: nenhuma tag/release; Authentication não foi alterado (missão separada).
- Bloqueio: nenhum no repositório. Pendência externa: o `AuthenticationMiddleware` upstream ainda responde 401 sem `WWW-Authenticate`.
- Próximo passo: decisão do proprietário sobre tag `v0.1.0` (não autorizada nesta missão).

## Veredito independente

**APROVADO para o release `v0.1.0`**, no SHA de código `e3060cfbe5e6f71aec55ef8eddfda9b6106f3203` (não em `6e26854`, que continha os defeitos abaixo). O núcleo de FIX-001 resistiu a todos os casos adversariais novos: nenhum caminho concedeu acesso indevido, e `UNAVAILABLE` nunca virou `GRANT`.

Escopo auditado: `6e26854824f2027b7b54a546937b75c7ec568001` (implementação) e `ae1577eb2de4f33d20abb5d3d578b2c9be656deb` (relatório). Nada além disso foi alterado; o repositório `authentication` não foi tocado.

## Defeitos encontrados e corrigidos

Nenhum defeito de autorização explorável foi encontrado em FIX-001. Três defeitos reais, todos de baixa severidade, foram corrigidos, cada um com regressão:

| # | Severidade | Defeito | Correção | Prova |
|---|---|---|---|---|
| 1 | Baixa (configuração insegura silenciosa) | `SINGLE_TENANT` aceitava um `TenantMembershipProviderInterface` e o ignorava. Quem configurava o provider acreditava ter isolamento por pertença e não tinha. | O construtor recusa o provider em `SINGLE_TENANT` (`InvalidArgumentException`). | `testMembershipProviderInSingleTenantModeIsRefusedInsteadOfSilentlyIgnored` |
| 2 | Baixa (documentação incorreta) | `THREAT-MODEL.md` ainda dizia "vote streams to 1,024 per call"; desde FIX-001 o limite é um orçamento único por decisão. | Texto corrigido. | Orçamento provado por `testVoteBudgetIsSharedByDirectBatchAndPolicyVotes` (24+1000 passa; 25+1000 e 1024+1 gate dão `UNAVAILABLE`). |
| 3 | Baixa (métrica enganosa) | A coluna de pico de memória do benchmark media o próprio array de amostras (≈100 KiB constantes, idêntico em todos os modos). | Amostras pré-alocadas, pico reiniciado e medição antes do `sort()`: agora 1,0–1,4 KiB (1 papel), 1,6–1,7 (10) e 13,3–13,4 (100). | `php benchmarks/run.php`. |

**Correção de um erro meu anterior.** O relatório REAUDIT-001 citou aumento de memória (76,0 → 89,3 KiB) como efeito da otimização. Esses números eram o artefato do item 3; a comparação de memória daquele relatório não é válida. A comparação de tempo continua válida.

Melhoria mensurável (sem mudança de decisão): a apuração de votos usa um contador e dois booleanos (`VoteTally`, `@internal`, criada e descartada dentro de uma decisão) em vez de uma lista de votos com dois laços. Todos os votos continuam consumidos, o limite e o tratamento de voto inválido não mudaram.

## Verificações de segurança (independentes)

| Área | Resultado |
|---|---|
| `SINGLE_TENANT` explícito / `STRICT_MULTITENANT` | Construtor exige o modo; estrito exige provider (já existia) e agora o modo único recusa provider. |
| Tenant confiável obrigatório no estrito | Contexto sem tenant: `DENIED tenant_context_required` antes de qualquer provider (teste existente + novo: zero consultas a providers, callbacks e gates). |
| Pertença do principal | Perguntada **apenas** sobre o tenant do contexto, uma vez por decisão, nunca sobre o do recurso, mesmo com exceção cross-tenant ativa. |
| Recursos globais e sem recurso | Exigem pertença; o callback cross-tenant nunca é consultado para recurso global. |
| Cross-tenant | Só limpa o veto do tenant-alvo; não concede, não dispensa a pertença nem a permissão. |
| Confusão de IDs entre empresas | Inteiro `1` e texto `"1"` são empresas distintas; dono com o mesmo ID local em outra empresa, ou sem tenant, não é dono (`explicit_denial`). |
| Falha de providers | Qualquer `Throwable`/`Error` (inclusive `TypeError` no provider de pertença) vira `UNAVAILABLE`; só o nome da classe é auditado, sem mensagem nem valor de tenant. |
| Precedência de negações | Negação vence concessão em qualquer ordem, inclusive no lote e quando um `DENY` precede uma falha do backend (resultado `UNAVAILABLE`, nunca concessão parcial). |
| Limites | 512 papéis atribuídos/efetivos; 1.024 votos por decisão, somando diretos, lote e políticas. |
| Forjamento | Decisão, request, contexto, recurso, principal e referência de dono recusam serialização (herdado de REAUDIT-001, reverificado). |
| Fibers e workers | Pertença suspensa e lote suspenso com dois principais intercalados não misturam estado. |

## Recurso autorizado e HTTP

- O handler recebe **a mesma instância** autorizada (`assertSame`). Atributo pré-existente é substituído; sem recurso, é removido; um segundo middleware na cadeia substitui o do primeiro.
- `AuthorizationResource` é `readonly` (reatribuição lança `Error`), mas o objeto em `subject` é do consumidor: mutá-lo após a decisão **não** reautoriza. É o limite de TOCTOU já documentado; não é eliminável pelo pacote.
- Respostas validadas: **302** (`Location: /login`, `Cache-Control: no-store`), **401** (só com `WWW-Authenticate` configurado, `no-store`), **403** e **503** (`no-store`, corpo genérico, sem `Location` nem `WWW-Authenticate`, sem código de razão nem identidade).
- Alvos de login hostis recusados: vazio, relativo, URL absoluta, `//`, `\`, `javascript:`, CRLF, NUL e tab.
- **Upstream, não do Authorization:** o `AuthenticationMiddleware` atual (pacote `authentication`) devolve seu próprio 401 sem `WWW-Authenticate` e encerra a cadeia antes do Authorization. Provado por teste (a cadeia termina em 401 e o manager não é chamado). Está em missão separada e não foi alterado aqui. Em uma cadeia real de sessão, o redirecionamento 302 do Authorization só ocorre se o upstream deixar o pedido passar.

## API e provider em lote

- `isDenied()` removido; nenhuma referência restante no código (só nos documentos que explicam a remoção). `GRANTED`/`DENIED`/`UNAVAILABLE` distinguíveis por `outcome`; só `isGranted()` é positivo.
- Lote recebe a lista efetiva **deduplicada, em ordem de descoberta, com os pais** (`editor, viewer, admin, root` para atribuições duplicadas), exatamente uma vez; não é chamado sem papéis; o caminho por papel nunca é usado quando o lote existe.
- Equivalência lote × por papel: 8 conjuntos de votos (nada, só abstenções, concessão, concessão+negação em ambas as ordens, direto×papel) dão o mesmo `outcome` e o mesmo `reasonCode`.
- Saídas malformadas do lote (string, lista aninhada, `null`, `true`, enum estranho, exceção após concessão) dão `UNAVAILABLE`.
- Limite do manager: um provider em lote **não consegue** indicar votos ausentes (os votos não carregam o papel de origem). Se o lote omitir um `DENY`, o manager não tem como detectar. Está documentado como responsabilidade do provider; não é defeito da biblioteca.

## Desempenho

Metodologia reproduzida (`php benchmarks/run.php`, PHP 8.5.13, Windows, processo isolado por cenário, 500 aquecimentos, 5.000 medidas, em memória). Medianas em µs, três execuções de cada versão:

| Papéis | Por papel antes | Por papel depois | Lote antes | Lote depois |
|---:|---:|---:|---:|---:|
| 1 | 4,2–4,4 | 4,2 | 5,0–5,3 | 4,8–5,1 |
| 10 | 14,3–14,6 | 12,5–13,1 | 12,7–13,0 | 12,0–12,2 |
| 100 | 112–116 | 99–102 | 89–92 | 81–83 |

Chamadas ao provider por decisão: por papel `1 + papéis`; lote `2` (exato e determinístico). Com 1 papel o lote é ligeiramente mais lento (≈0,7 µs, custo de gerador): o ganho está na redução de chamadas, que num provider com banco domina. **Sem comparação com Laravel ou Symfony**: não há benchmark comparável, então nenhuma afirmação de superioridade é feita.

## Testes adversariais acrescentados

`tests/Adversarial/StrictTenancyBatchAndHttpAuditTest.php`: 45 testes (incluindo conjuntos de dados) em 4 blocos: tenancy estrita, lote, borda HTTP e orçamento de votos. Suíte: **100 → 145 testes, 214 → 322 asserções**. Cada teste fixa um risco listado acima; nenhum duplica casos anteriores.

## Homologação

| Verificação | Resultado |
|---|---|
| `composer check` (validate strict, lint 53 arquivos, PHPUnit, PHPStan máximo sem ignores nem baseline, `composer audit`, demo) | Passou |
| Code Audit `scan --changed` | 0 achados |
| Git-meta `origin/main..HEAD` com a política do git-guard | 0 achados |
| CI do SHA `e3060cf` (run 50546601750) | **11/11 verdes**: PHP 8.1, 8.2, 8.3, 8.4, 8.5 em Ubuntu e Windows + Code Audit/Git metadata |
| Consumidor externo (clone limpo do GitHub em `e3060cf`, projeto vazio, dependências do Packagist) | Decisão `DENIED default_deny`; estrito sem provider recusado; `composer audit` limpo |

Nenhuma tag, release ou publicação no Packagist foi criada.

## Limitações comprovadas (não alteradas)

1. TOCTOU: o pacote entrega o recurso autorizado, mas não congela a persistência.
2. Provider em lote pode omitir votos sem detecção possível.
3. Sem recurso, a pertença é verificada, mas coleções devem ser filtradas pelo consumidor com o tenant do contexto.
4. Em `SINGLE_TENANT` não há isolamento por tenant: a escolha do modo é uma afirmação da aplicação.
5. IDs de tenant de texto distinguem maiúsculas; um provider sobre banco com collation insensível pode confundir `Acme` e `acme`. Responsabilidade do adaptador.
6. Dono sem tenant nunca é dono em modo estrito (falha segura; é preciso informar o tenant na `PrincipalReference`).
7. `AuthenticationMiddleware` upstream: 401 sem challenge e sem redirecionamento (missão separada).
8. Cache de provider e atomicidade de revogação são do consumidor.

## Arquivos alterados

`src/Authorization/AuthorizationManager.php`, `src/Authorization/VoteTally.php` (novo), `benchmarks/run.php`, `tests/Adversarial/StrictTenancyBatchAndHttpAuditTest.php` (novo), `THREAT-MODEL.md`, `README.md`, `docs/INTEGRATION.md`, `CHANGELOG.md` e este relatório.

## Commits

- `e3060cfbe5e6f71aec55ef8eddfda9b6106f3203`: código, testes e documentação (coberto pela CI 11/11).
- O commit deste relatório contém apenas documentação.
