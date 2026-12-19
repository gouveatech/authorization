<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Role;

use GouveaTech\Authorization\Exception\InvalidRoleHierarchyException;

/** Immutable, validated role inheritance graph. Child roles inherit permissions from each listed parent. */
final class RoleHierarchy
{
    private const MAX_ROLES = 512;

    /** @var array<string, list<string>> */
    private array $parentsByRole;

    /** @param array<array-key, mixed> $parentsByRole */
    public function __construct(array $parentsByRole = [])
    {
        $graph = [];
        foreach ($parentsByRole as $child => $parents) {
            if (!is_string($child)) {
                throw new InvalidRoleHierarchyException('The role hierarchy is invalid.');
            }
            $childName = new RoleName($child);
            if (!is_array($parents) || count($parents) > self::MAX_ROLES) {
                throw new InvalidRoleHierarchyException('The role hierarchy is invalid.');
            }

            $graph[$childName->value] = [];
            foreach ($parents as $parent) {
                if (!is_string($parent)) {
                    throw new InvalidRoleHierarchyException('The role hierarchy is invalid.');
                }
                $graph[$childName->value][] = (new RoleName($parent))->value;
            }
            $graph[$childName->value] = array_values(array_unique($graph[$childName->value]));
        }

        if (count($graph) > self::MAX_ROLES) {
            throw new InvalidRoleHierarchyException('The role hierarchy is too large.');
        }

        $this->assertAcyclic($graph);
        $this->parentsByRole = $graph;
    }

    /**
     * @param iterable<RoleName> $assignedRoles
     * @return list<RoleName>
     */
    public function effectiveRoles(iterable $assignedRoles): array
    {
        $effective = [];
        $queue = [];
        foreach ($assignedRoles as $role) {
            $queue[] = $role->value;
        }

        while ($queue !== []) {
            $name = array_shift($queue);
            if (isset($effective[$name])) {
                continue;
            }
            if (count($effective) >= self::MAX_ROLES) {
                throw new InvalidRoleHierarchyException('The effective role set is too large.');
            }

            $effective[$name] = new RoleName($name);
            foreach ($this->parentsByRole[$name] ?? [] as $parent) {
                $queue[] = $parent;
            }
        }

        return array_values($effective);
    }

    /** @param array<string, list<string>> $graph */
    private function assertAcyclic(array $graph): void
    {
        $visiting = [];
        $visited = [];
        $walk = function (string $role) use (&$walk, &$visiting, &$visited, $graph): void {
            if (isset($visiting[$role])) {
                throw new InvalidRoleHierarchyException('Role inheritance cannot contain a cycle.');
            }
            if (isset($visited[$role])) {
                return;
            }

            $visiting[$role] = true;
            foreach ($graph[$role] ?? [] as $parent) {
                $walk($parent);
            }
            unset($visiting[$role]);
            $visited[$role] = true;
        };

        foreach (array_keys($graph) as $role) {
            $walk($role);
        }
    }
}
