# gouveatech/authorization v0.2.1

Install the stable patch release from Packagist:

```sh
composer require gouveatech/authorization:^0.2.1
```

This patch corrects the distributed demo's Composer autoloader lookup so the example runs both from the repository and after installation in a consumer project. A regression test exercises the installed-package layout. No runtime Authorization API or dependency changed. The `0.2.0` source-available license terms remain in force.

See the complete terms in [LICENSE](../LICENSE).
