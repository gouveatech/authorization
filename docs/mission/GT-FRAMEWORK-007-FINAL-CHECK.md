# GT-FRAMEWORK-007-FINAL-CHECK

## Retomada
- Feito e provado: o contrato em lote tinha fragilidade corrigível (omissão de papel indistinguível de "sem votos"); corrigido em `def46f8` com cobertura por papel, sem N+1; CI 11/11.
- Decisões fechadas: sem tag/release; provider confiável que informa votos errados continua fora da proteção.
- Bloqueio: nenhum. Pendência externa: 401 sem challenge no `authentication`.
- Próximo passo: decisão do proprietário sobre a tag `v0.1.0`.

## Conclusão

**Aprovado para publicação: `def46f8613296e9463f894baea951e6e9eef150c`** (substitui `e3060cf` como candidato; a base `e3060cf` tinha o contrato antigo).

## Análise

O contrato anterior devolvia `iterable<AuthorizationVote>` sem associar votos a papéis. Consequência provada: um provider que esquecesse um papel (por exemplo, a consulta em lote não trouxe a linha de um papel que continha um `DENY`) respondia exatamente como um provider cujos papéis legitimamente não têm voto. O manager não tinha como distinguir; o resultado podia ser uma concessão baseada em dados incompletos. Isso é fragilidade do **contrato**, corrigível sem consulta por papel, e não apenas responsabilidade do adapter (a REAUDIT-002 a registrava como limite; a análise pontual mostra que parte dele era evitável).

## Correção

`roleVotesForRoles()` agora retorna `array<string, iterable<AuthorizationVote>>`: **uma entrada para cada papel solicitado, com a chave `RoleName::$value`**, e lista vazia para "sem votos". O manager exige cobertura exata:

- papel solicitado ausente, chave extra, lista posicional, resposta vazia ou entrada não iterável: `UNAVAILABLE` (`authorization_provider_failure`);
- votos inválidos, excesso de votos e exceções continuam `UNAVAILABLE`;
- deny-overrides atravessa todas as entradas; o orçamento de 1.024 votos continua único por decisão;
- uma única chamada ao provider por decisão (sem N+1); o custo extra é uma verificação de chave por papel;
- chaves não numéricas por construção (`RoleName` começa com letra), então o PHP não as converte em inteiro.

Complexidade: um método privado (`collectCoveredBatch`) e uma assinatura. Interface ainda não publicada, então não há quebra de consumidores.

## O que a cobertura detecta e o que não detecta

| Situação | Detectável | Resultado |
|---|---|---|
| Papel esquecido, resposta vazia, papel extra, formato posicional, entrada não iterável | Sim | `UNAVAILABLE` |
| Papel coberto com lista vazia (ausência legítima) | Distinguível de omissão | `DENIED default_deny` |
| Papel coberto com votos que o adapter confiável calculou **errado** (ou deliberadamente falsos) | **Não** | Sem proteção; o manager confia no conteúdo |
| Voto `DENY` suprimido dentro de uma entrada presente | **Não** | Sem proteção |

Nenhuma proteção contra provider que forneça dados falsos é prometida; a cobertura só transforma omissão acidental em falha segura. O contrato exigido está em `BatchPermissionAssignmentProviderInterface`, `docs/API.md` e `docs/INTEGRATION.md`.

## Regressão (testes)

13 respostas malformadas do lote (inclui os 4 casos novos de cobertura: omitido, omitido que escondia um deny, extra, papel errado com contagem certa, lista posicional) mais:
- `testCompleteAnswerWithLegitimatelyEmptyRolesIsAcceptedAndAbstentionStillDenies`;
- `testDenyOnAnyCoveredRoleOverridesGrantsOnTheOthers`;
- os testes anteriores de equivalência lote × por papel, orçamento, Fibers, ordem e deduplicação foram adaptados ao novo formato e continuam verdes.

Suíte: 145 → **154 testes, 340 asserções**.

## Desempenho (reprodução)

Mesma metodologia da REAUDIT-002. Medianas em µs (duas execuções): 1 papel por papel 4,0–4,1 / lote 4,9–5,0; 10 papéis 12,8–12,9 / 13,8–14,2; 100 papéis 95,8–96,0 / 103,5–108,2. Chamadas ao provider continuam `1 + papéis` contra `2`.

Em memória, o lote agora é ≈8–12% **mais lento** que o por papel com 10–100 papéis (antes ≈15% mais rápido), porque o adapter do benchmark monta um mapa por papel e o manager confere as chaves. Não há ganho de CPU a alegar para provider em memória; o ganho do lote é a redução de consultas (N+1 para 1), que domina com banco ou serviço remoto. O pico de memória do lote cresce (≈32 KiB com 100 papéis contra ≈13 KiB). Sem comparação com Laravel ou Symfony.

## Homologação

| Verificação | Resultado |
|---|---|
| `composer check` (validate, lint 53 arquivos, PHPUnit, PHPStan máximo sem ignores nem baseline, audit, demo) | Passou |
| Code Audit `scan --changed` e git-meta `origin/main..HEAD` | 0 achados |
| CI de `def46f8` (run 50550748645) | 11/11 verdes: PHP 8.1–8.5 em Ubuntu e Windows + Code Audit/Git metadata |
| Evidências reaproveitadas da REAUDIT-002 | Modo estrito, HTTP, consumidor externo (instalação limpa em `e3060cf`; o contrato mudou só no lote, que o consumidor não usa) |

Não foi criada tag nem release.

## Limitações remanescentes

TOCTOU do recurso; `SINGLE_TENANT` sem isolamento; collation de tenant de texto; 401 sem challenge no `authentication`; provider confiável com conteúdo errado (tabela acima).

## Arquivos

`src/Authorization/AuthorizationManager.php`, `src/Contract/BatchPermissionAssignmentProviderInterface.php`, `benchmarks/run.php`, os dois arquivos de testes adversariais, `docs/API.md`, `docs/INTEGRATION.md`, `CHANGELOG.md` e este relatório.
