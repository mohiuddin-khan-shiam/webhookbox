## Summary

Describe what changed and why.

## Verification

- [ ] `composer validate --strict`
- [ ] `find src public tests -name '*.php' -exec php -l {} +`
- [ ] `vendor/bin/phpstan analyse --no-progress`
- [ ] `vendor/bin/phpunit`

## Security Checklist

- [ ] `declare(strict_types=1);` present in all touched PHP files
- [ ] All SQL statements strictly parameterized
- [ ] All HTML outputs escaped via `View::escape()`
- [ ] Secret/token comparisons use `hash_equals()`
- [ ] Zero external CDNs / zero runtime Composer deps preserved
