<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Role;

use GouveaTech\Authorization\Exception\InvalidRoleHierarchyException;

/** Immutable, validated role inheritance graph. Child roles inherit permissions from each listed parent. */
final class RoleHierarchy
{
    private const MAX_ROLES = 512;

    /** @var array<string, list<RoleName>> */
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
        $parents = [];
        foreach ($graph as $child => $parentNames) {
            $parents[$child] = array_map(static fn (string $name): RoleName => new RoleName($name), $parentNames);
        }
        $this->parentsByRole = $parents;
    }

    /**
     * Expands assigned roles with every inherited parent, each exactly once, in discovery order.
     * Both the assignment stream and the expansion are bounded, so a faulty provider cannot spin forever.
     *
     * @param iterable<mixed> $assignedRoles Provider output; anything other than RoleName is rejected.
     * @return list<RoleName>
     */
    public function effectiveRoles(iterable $assignedRoles): array
    {
        $effective = [];
        $queue = [];
        $assigned = 0;
        foreach ($assignedRoles as $role) {
            if (++$assigned > self::MAX_ROLES) {
                throw new InvalidRoleHierarchyException('The assigned role set is too large.');
            }
            if (!$role instanceof RoleName) {
                throw new InvalidRoleHierarchyException('An assigned role is invalid.');
            }
            $queue[] = $role;
        }

        for ($cursor = 0; isset($queue[$cursor]); $cursor++) {
            $role = $queue[$cursor];
            if (isset($effective[$role->value])) {
                continue;
            }
            if (count($effective) >= self::MAX_ROLES) {
                throw new InvalidRoleHierarchyException('The effective role set is too large.');
            }
            $effective[$role->value] = $role;
            foreach ($this->parentsByRole[$role->value] ?? [] as $parent) {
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
