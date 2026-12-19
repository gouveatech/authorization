<?php

declare(strict_types=1);

use GouveaTech\Authorization\Authorization\AuthorizationManager;
use GouveaTech\Authorization\Context\AuthorizationContext;
use GouveaTech\Authorization\Contract\PermissionAssignmentProviderInterface;
use GouveaTech\Authorization\Contract\RoleAssignmentProviderInterface;
use GouveaTech\Authorization\Decision\AuthorizationVote;
use GouveaTech\Authorization\Identity\AuthorizationPrincipal;
use GouveaTech\Authorization\Permission\PermissionName;
use GouveaTech\Authorization\Request\AuthorizationRequest;
use GouveaTech\Authorization\Role\RoleName;

require dirname(__DIR__) . '/vendor/autoload.php';

$scenario = $argv[1] ?? null;
if ($scenario === null) {
    printf("PHP %s; 5000 measured decisions per scenario after 500 warmups.\n", PHP_VERSION);
    printf("Roles | median us | p95 us | peak memory delta KiB (isolated process, includes sample harness)\n");

    foreach ([1, 10, 100] as $roleCount) {
        $process = proc_open(
            [PHP_BINARY, __FILE__, (string) $roleCount],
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
    exit(0);
}

if (!in_array($scenario, ['1', '10', '100'], true)) {
    throw new InvalidArgumentException('The role-count scenario must be 1, 10, or 100.');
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

final class BenchmarkPermissions implements PermissionAssignmentProviderInterface
{
    public function __construct(private string $grantingRole)
    {
    }
    public function directVotesFor(
        AuthorizationPrincipal $principal,
        PermissionName $permission,
        AuthorizationContext $context,
    ): iterable {
        return [];
    }
    public function roleVotesFor(
        RoleName $role,
        AuthorizationPrincipal $principal,
        PermissionName $permission,
        AuthorizationContext $context,
    ): iterable {
        return $role->value === $this->grantingRole && $permission->value === 'bench.read'
            ? [AuthorizationVote::GRANT]
            : [AuthorizationVote::ABSTAIN];
    }
}

$iterations = 5000;
$roleCount = (int) $scenario;
$principal = new AuthorizationPrincipal('user', 'benchmark', 'bench', 'v1');
$permission = new PermissionName('bench.read');
$context = new AuthorizationContext();

$roles = [];
for ($index = 0; $index < $roleCount; $index++) {
    $roles[] = new RoleName(sprintf('role-%03d', $index));
}
$grantingRole = $roles[array_key_last($roles)]->value;
$manager = new AuthorizationManager(new BenchmarkRoles($roles), new BenchmarkPermissions($grantingRole));
$request = new AuthorizationRequest($principal, $permission, $context);

for ($warmup = 0; $warmup < 500; $warmup++) {
    $manager->decide($request);
}

$memoryBefore = memory_get_peak_usage(false);
$samples = [];
for ($iteration = 0; $iteration < $iterations; $iteration++) {
    $started = hrtime(true);
    $decision = $manager->decide($request);
    $samples[] = hrtime(true) - $started;
    if (!$decision->isGranted()) {
        throw new RuntimeException('Benchmark expected an explicit grant.');
    }
}
sort($samples, SORT_NUMERIC);
$median = $samples[(int) floor(($iterations - 1) * 0.50)] / 1000;
$p95 = $samples[(int) floor(($iterations - 1) * 0.95)] / 1000;
$memoryDelta = max(0, memory_get_peak_usage(false) - $memoryBefore) / 1024;
printf("%5d | %9.2f | %7.2f | %10.1f\n", $roleCount, $median, $p95, $memoryDelta);
