# GT-FRAMEWORK-007-FIX-001

## Retomada
- Feito e provado: isolamento estrito, handoff do recurso, API explícita, responders HTTP e provider em lote; `composer check` passou com 100 testes.
- Decisões: `SINGLE_TENANT` e `STRICT_MULTITENANT` explícitos; nenhum schema, tag ou release estável.
- Limitação externa: o Authentication middleware atual ainda responde 401 sem challenge antes de Authorization; seu repositório está fora deste escopo.
- Próximo passo: auditorias Git, commit/push, verificar a matriz CI e liberar a reserva.

## Resultado

A implementação candidata desta missão está concluída no repositório `gouveatech/authorization`. As correções anteriores do Claudinho em `f7c7096` e o relatório de reauditoria `772ff73` foram preservados. Nenhum schema de banco foi definido, nenhuma funcionalidade de produto foi alterada, nenhum dado real foi usado e nenhuma tag/release estável ou deploy foi realizado.

## Soluções e contratos

### Isolamento multitenant

- `AuthorizationManager` exige `AuthorizationTenantMode::SINGLE_TENANT` ou `STRICT_MULTITENANT` na construção.
- Strict mode exige `TenantMembershipProviderInterface`. Para cada decisão, exige `AuthorizationContext::tenant` e chama `belongsTo(principal, tenant)` antes de consultar permissões, papéis ou políticas. Contexto ausente e não pertença resultam em `DENIED`; exceção/inconsistência do provider resulta em `UNAVAILABLE`.
- A pertença é verificada também em pedidos sem recurso e recursos globais. O provider retorna `false` para não pertença conhecida e lança exceção quando não consegue determinar a pertença.
- `AuthorizationResourceScope::TENANT_SCOPED` é o padrão. `GLOBAL` é explícito e não pode carregar tenant. Global ignora apenas a comparação com o tenant do recurso; exige pertença do principal ao tenant de contexto em strict mode e a permissão/política normal.
- `CrossTenantAuthorizationInterface` é consultado somente para exceção explícita a um recurso tenant-scoped com context/resource tenants distintos. Não ignora a pertença ao tenant de contexto e não concede a operação; a avaliação normal ainda precisa conceder.
- `PrincipalReference` pode carregar o tenant. `ResourceOwnershipPolicy` compara a referência do owner com a identidade do principal no tenant de contexto, evitando igualdade acidental de IDs locais entre empresas.
- Não foi imposto schema ou adapter de banco.

### Integridade e concorrência do recurso

- Após grant, `AuthorizationMiddleware::AUTHORIZED_RESOURCE_ATTRIBUTE` contém a mesma instância de `AuthorizationResource` usada na decisão. Um valor anterior sob essa chave é substituído; quando nenhum recurso foi resolvido, o atributo anterior é removido.
- Isso impede substituição pelo atributo preexistente da requisição e fornece ao handler o objeto efetivamente autorizado.
- A biblioteca não controla mutações concorrentes na persistência nem torna imutável o objeto de domínio dentro de `AuthorizationResource`; portanto, não elimina TOCTOU. Consumidores que necessitem consistência devem envolver lookup, decisão e mutação na mesma transação, usar lock apropriado ou revalidar recurso e autorização na transação de escrita.

### API e HTTP

- `AuthorizationDecision::isDenied()` foi removido da API candidata. `isGranted()` continua sendo o único predicado positivo; `outcome` distingue `DENIED` de `UNAVAILABLE`, e `isUnavailable()` permanece disponível.
- `AuthorizationMiddleware` exige `AuthenticationFailureResponderInterface`. `SessionLoginRedirectResponder` envia 302 para caminho local validado, sem desafio Bearer fictício. `WwwAuthenticateResponder` gera 401 com o challenge explicitamente configurado para o mecanismo HTTP real. Um responder customizado que tente retornar 401 sem `WWW-Authenticate` é convertido em 503.
- Decisão negada retorna 403; autorização indisponível retorna 503. As respostas próprias do middleware são genéricas e `Cache-Control: no-store`.
- **Limitação de integração fora do repositório desta missão:** o middleware existente em `gouveatech/authentication/src/Http/AuthenticationMiddleware.php` termina a cadeia antes de Authorization para sessão ausente e produz seu próprio 401 sem `WWW-Authenticate`. A alteração desse middleware excede o escopo `gouveatech/authorization`; não afirmo conformidade HTTP ponta a ponta enquanto essa integração upstream não for corrigida. A rota de sessão configurada diretamente no middleware de Authorization responde com redirect adequado.

### Resolução de papéis em lote

- Adicionado `BatchPermissionAssignmentProviderInterface::roleVotesForRoles()`, opcional e implementado em conjunto com `PermissionAssignmentProviderInterface`.
- Um provider batch recebe a lista de papéis efetivos e retorna todos os votos relevantes. A manager mantém deny-overrides e limites comuns; sem essa interface, providers simples continuam usando `roleVotesFor()` por papel.
- O limite de consumo passou a ser 1.024 votos combinados por decisão, incluindo providers e políticas. Os limites existentes de 512 papéis atribuídos e 512 efetivos foram preservados.

## Validação local

Executado em Windows com PHP 8.5.13 e Composer 2.9.5:

| Verificação | Resultado |
|---|---|
| `composer validate --strict --no-check-publish` | Passou |
| `composer lint` | Passou; lint em 51 arquivos |
| `composer test` | Passou; 100 testes e 214 assertions (baseline anterior: 82/165) |
| `composer analyse` | Passou em PHPStan nível máximo; sem erros |
| `composer audit --locked` | Passou; nenhum advisory encontrado |
| `composer demo` | Passou com modo estrito, membership sintética e resource global explícito |
| `composer check` | Passou com todas as verificações acima |

### Benchmark

`php benchmarks/run.php` executou em processos isolados no PHP 8.5.13, com 500 aquecimentos e 5.000 decisões medidas por combinação. O provider em memória concede no último papel para percorrer todos os papéis no caso por papel. Cada decisão também faz uma consulta direta ao provider, incluída nas contagens.

| Papéis | Provider | Mediana (µs) | p95 (µs) | Chamadas permission provider / decisão |
|---:|---|---:|---:|---:|
| 1 | por papel | 4,20 | 5,00 | 2 |
| 1 | batch | 5,00 | 5,20 | 2 |
| 10 | por papel | 14,00 | 14,90 | 11 |
| 10 | batch | 12,70 | 16,00 | 2 |
| 100 | por papel | 111,00 | 140,70 | 101 |
| 100 | batch | 87,50 | 110,20 | 2 |

Os tempos não representam latência de banco: o benchmark é em memória. A evidência principal é a contagem determinística de chamadas, que cai de `1 + papéis efetivos` para duas chamadas totais (consulta direta e uma consulta batch).

## Auditoria, publicação e CI

### Evidência desta execução

- Code Audit `scan --changed`: passou, 0 achados em 30 arquivos.
- Git metadata audit (`origin/main..HEAD`): passou para o commit de implementação, 1 commit verificado, 0 achados.
- Commit de implementação homologado: `6e26854824f2027b7b54a546937b75c7ec568001` (`fix(authorization): enforce strict tenant authorization`).
- Push de `main`: concluído em `origin`; sem force push.
- GitHub Actions run [#5](https://github.com/gouveatech/authorization/actions/runs/50539843188): sucesso; 10 jobs de matriz (PHP 8.1–8.5 em Ubuntu e Windows) e o job de Code Audit/Git metadata concluídos sem falhas.
- SHA do código coberto pela CI e publicado: `6e26854824f2027b7b54a546937b75c7ec568001`.
- A reserva será liberada após o commit/push desta atualização final do relatório.

Nenhuma tag/release estável será criada nesta missão. A implementação será devolvida para auditoria independente final do Claudinho.

## Arquivos alterados

- `src/Authorization/AuthorizationManager.php`; `src/Authorization/AuthorizationTenantMode.php`.
- `src/Contract/AuthenticationFailureResponderInterface.php`; `src/Contract/BatchPermissionAssignmentProviderInterface.php`; `src/Contract/TenantMembershipProviderInterface.php`.
- `src/Decision/AuthorizationDecision.php`; `src/Http/AuthorizationMiddleware.php`; `src/Http/SessionLoginRedirectResponder.php`; `src/Http/WwwAuthenticateResponder.php`.
- `src/Identity/AuthorizationPrincipal.php`; `src/Identity/PrincipalReference.php`; `src/Policy/ResourceOwnershipPolicy.php`; `src/Policy/TenantBoundaryPolicy.php`.
- `src/Request/AuthorizationResource.php`; `src/Request/AuthorizationResourceScope.php`.
- `tests/Adversarial/AdversarialAuthorizationTest.php`; `tests/Authorization/AuthorizationManagerTest.php`; `tests/Core/AuthorizationServiceProviderTest.php`; `tests/Http/AuthorizationMiddlewareTest.php`; `tests/Support/AuthorizationDoubles.php`.
- `benchmarks/run.php`; `examples/demo.php`; `README.md`; `ARCHITECTURE.md`; `THREAT-MODEL.md`; `CHANGELOG.md`; `docs/AI.md`; `docs/API.md`; `docs/INTEGRATION.md`; este relatório.
