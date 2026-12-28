<?php

declare(strict_types=1);

namespace GouveaTech\Authorization\Tests\Examples;

use PHPUnit\Framework\TestCase;
use RuntimeException;

final class InstalledDemoTest extends TestCase
{
    public function testDemoResolvesTheConsumerAutoloaderWhenInstalledByComposer(): void
    {
        $projectRoot = dirname(__DIR__, 2);
        $projectAutoload = $projectRoot . '/vendor/autoload.php';
        self::assertFileExists($projectAutoload);

        $installedDemo = $projectRoot . '/vendor/gouveatech/authorization/examples/demo.php';
        $sourceDemo = is_file($installedDemo) ? $installedDemo : $projectRoot . '/examples/demo.php';
        self::assertFileExists($sourceDemo);

        $consumerRoot = sys_get_temp_dir() . '/gouveatech-authorization-consumer-' . bin2hex(random_bytes(12));
        $exampleDirectory = $consumerRoot . '/vendor/gouveatech/authorization/examples';
        if (file_exists($consumerRoot) || is_link($consumerRoot)) {
            throw new RuntimeException('The generated temporary Composer consumer path already exists.');
        }

        try {
            if (!mkdir($exampleDirectory, 0700, true)) {
                throw new RuntimeException('Could not create the temporary Composer consumer layout.');
            }

            $autoloadShim = "<?php\nrequire " . var_export($projectAutoload, true) . ";\n";
            if (file_put_contents($consumerRoot . '/vendor/autoload.php', $autoloadShim) === false) {
                throw new RuntimeException('Could not create the temporary Composer autoloader.');
            }

            $installedExample = $exampleDirectory . '/demo.php';
            if (!copy($sourceDemo, $installedExample)) {
                throw new RuntimeException('Could not copy the Authorization demo into the Composer consumer layout.');
            }

            $descriptors = [
                0 => ['pipe', 'r'],
                1 => ['pipe', 'w'],
                2 => ['pipe', 'w'],
            ];
            $process = proc_open([PHP_BINARY, $installedExample], $descriptors, $pipes, $consumerRoot);
            if (!is_resource($process)) {
                throw new RuntimeException('Could not start the installed Authorization demo.');
            }

            fclose($pipes[0]);
            $stdout = stream_get_contents($pipes[1]);
            $stderr = stream_get_contents($pipes[2]);
            fclose($pipes[1]);
            fclose($pipes[2]);
            $exitCode = proc_close($process);

            self::assertSame(0, $exitCode, trim((string) $stdout . (string) $stderr));
            self::assertStringContainsString('Authorization demo passed', (string) $stdout);
        } finally {
            $this->removeTree($consumerRoot);
        }
    }

    private function removeTree(string $path): void
    {
        if (is_link($path) || is_file($path)) {
            unlink($path);
            return;
        }

        if (!is_dir($path)) {
            return;
        }

        $entries = scandir($path);
        if ($entries === false) {
            throw new RuntimeException('Could not inspect the temporary Composer consumer directory.');
        }

        foreach ($entries as $entry) {
            if ($entry !== '.' && $entry !== '..') {
                $this->removeTree($path . DIRECTORY_SEPARATOR . $entry);
            }
        }

        rmdir($path);
    }
}
