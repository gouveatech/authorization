<?php

declare(strict_types=1);

use GouveaTech\Authorization\Authorization\AuthorizationManager;
use GouveaTech\Authorization\Authorization\AuthorizationTenantMode;
use GouveaTech\Authorization\Context\AuthorizationContext;
use GouveaTech\Authorization\Contract\BatchPermissionAssignmentProviderInterface;
use GouveaTech\Authorization\Contract\PermissionAssignmentProviderInterface;
use GouveaTech\Authorization\Contract\RoleAssignmentProviderInterface;
use GouveaTech\Authorization\Decision\AuthorizationVote;
use GouveaTech\Authorization\Identity\AuthorizationPrincipal;
use GouveaTech\Authorization\Permission\PermissionName;
use GouveaTech\Authorization\Request\AuthorizationRequest;
use GouveaTech\Authorization\Role\RoleName;

require dirname(__DIR__) . '/vendor/autoload.php';

$roleScenario = $argv[1] ?? null;
$providerMode = $argv[2] ?? null;
if ($roleScenario === null) {
    printf("PHP %s; 5,000 measured decisions after 500 warmups per isolated scenario.\n", PHP_VERSION);
    printf("Mode      | Roles | median us | p95 us | peak KiB | permission calls | calls/decision\n");

    foreach ([1, 10, 100] as $roleCount) {
        foreach (['per-role', 'batch'] as $mode) {
            $process = proc_open(
                [PHP_BINARY, __FILE__, (string) $roleCount, $mode],
                [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
                $pipes,
                dirname(__DIR__),
            );
            if (!is_resource($process)) {
                throw new RuntimeException('Unable to start an isolated benchmark scenario.');
            }

            $stdout = stream_get_contents($pipes[1]);
            $stderr = stream_get_contents($pipes[2]);
            fclose($pipes[1]);
            fclose($pipes[2]);
            $status = proc_close($process);
            if ($status !== 0) {
                fwrite(STDERR, (string) $stderr);
                exit($status);
            }
            echo $stdout;
        }
    }
    exit(0);
}

if (!in_array($roleScenario, ['1', '10', '100'], true) || !in_array($providerMode, ['per-role', 'batch'], true)) {
    throw new InvalidArgumentException('Expected a role count of 1, 10, or 100 and provider mode per-role or batch.');
}

final class BenchmarkRoles implements RoleAssignmentProviderInterface
{
    /** @param list<RoleName> $roles */
    public function __construct(private array $roles)
    {
    }
    public function rolesFor(AuthorizationPrincipal $principal, AuthorizationContext $context): iterable
    {
        return $this->roles;
    }
}

class BenchmarkPermissionCalls implements PermissionAssignmentProviderInterface
{
    public int $calls = 0;

    public function __construct(protected string $grantingRole)
    {
    }

    public function directVotesFor(
        AuthorizationPrincipal $principal,
        PermissionName $permission,
        AuthorizationContext $context,
    ): iterable {
        $this->calls++;
        return [];
    }

    public function roleVotesFor(
        RoleName $role,
        AuthorizationPrincipal $principal,
        PermissionName $permission,
        AuthorizationContext $context,
    ): iterable {
        $this->calls++;
        return $this->voteForRole($role, $permission);
    }

    /** @return list<AuthorizationVote> */
    protected function voteForRole(RoleName $role, PermissionName $permission): array
    {
        return $role->value === $this->grantingRole && $permission->value === 'bench.read'
            ? [AuthorizationVote::GRANT]
            : [AuthorizationVote::ABSTAIN];
    }
}

final class BenchmarkBatchPermissionCalls extends BenchmarkPermissionCalls implements BatchPermissionAssignmentProviderInterface
{
    public function roleVotesForRoles(
        array $roles,
        AuthorizationPrincipal $principal,
        PermissionName $permission,
        AuthorizationContext $context,
    ): array {
        $this->calls++;
        $answer = [];
        foreach ($roles as $role) {
            $answer[$role->value] = $this->voteForRole($role, $permission);
        }

        return $answer;
    }
}

$iterations = 5000;
$warmups = 500;
$roleCount = (int) $roleScenario;
$principal = new AuthorizationPrincipal('user', 'benchmark', 'bench', 'v1');
$permission = new PermissionName('bench.read');
$context = new AuthorizationContext();

$roles = [];
for ($index = 0; $index < $roleCount; $index++) {
    $roles[] = new RoleName(sprintf('role-%03d', $index));
}
$grantingRole = $roles[array_key_last($roles)]->value;
$provider = $providerMode === 'batch'
    ? new BenchmarkBatchPermissionCalls($grantingRole)
    : new BenchmarkPermissionCalls($grantingRole);
$manager = new AuthorizationManager(new BenchmarkRoles($roles), $provider, AuthorizationTenantMode::SINGLE_TENANT);
$request = new AuthorizationRequest($principal, $permission, $context);

for ($warmup = 0; $warmup < $warmups; $warmup++) {
    $manager->decide($request);
}

$samples = array_fill(0, $iterations, 0);
if (function_exists('memory_reset_peak_usage')) {
    memory_reset_peak_usage();
}
$memoryBefore = memory_get_peak_usage(false);
for ($iteration = 0; $iteration < $iterations; $iteration++) {
    $started = hrtime(true);
    $decision = $manager->decide($request);
    $samples[$iteration] = hrtime(true) - $started;
    if (!$decision->isGranted()) {
        throw new RuntimeException('Benchmark expected an explicit grant.');
    }
}
$memoryDelta = max(0, memory_get_peak_usage(false) - $memoryBefore) / 1024;
sort($samples, SORT_NUMERIC);
$median = $samples[(int) floor(($iterations - 1) * 0.50)] / 1000;
$p95 = $samples[(int) floor(($iterations - 1) * 0.95)] / 1000;
$decisions = $iterations + $warmups;
$callsPerDecision = $provider->calls / $decisions;
printf(
    "%9s | %5d | %9.2f | %7.2f | %8.1f | %16d | %14.2f\n",
    $providerMode,
    $roleCount,
    $median,
    $p95,
    $memoryDelta,
    $provider->calls,
    $callsPerDecision,
);
