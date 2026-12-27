# Contributing

Thank you for contributing to `webhookbox`.

## Guidelines

1. Preserve zero runtime Composer dependencies and zero external frontend CDNs.
2. Add `declare(strict_types=1);` to every PHP file.
3. Parameterize every SQL statement — never interpolate user input into SQL.
4. Escape every dynamic HTML value with `View::escape()` and compare secrets/tokens with `hash_equals()`.
5. Run locally before opening a pull request:
   - `composer validate --strict`
   - `find src public tests -name '*.php' -exec php -l {} +`
   - `vendor/bin/phpstan analyse`
   - `vendor/bin/phpunit`
